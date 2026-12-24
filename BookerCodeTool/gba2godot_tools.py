# -*- coding: utf-8 -*-

"""gba2godot 子命令工具集：编排外部确定性工具 + LLM 修错（开放工具调用循环）。

- 工具型命令，无 `_agent.py`；`Gba2GodotTools(ToolsMixin)`，外部工具封装为 `tool_*` 方法。
- LLM 负责编排/推断/修错；**门禁是确定性的**（由 `tool_check_gate` 依工具结果判定）。
- 外部工具（gbarecomp / cmake / mGBA / godot / gbakit / romdevtools）缺失时，
  `tool_rom_info` 与 `tool_analyze` 仍有**纯 Python 兜底**（ROM 头解析 + 静态符号扫描），
  使 `--dry-run` 在无工具链、无 LLM 时即可完成侦察与静态分析。
- `tool_translate` / `tool_build_native` 会把完整 stdout/stderr 写入日志，供 LLM 诊断。
- `tool_frame_verify` 只返回结构化 diff 报告，不返回原始图像。
"""

import json
import logging
import os
import re
import shutil
import struct
import subprocess
import traceback
from os import path
from typing import Any, Callable, Dict, List, Optional, Type

from pydantic import BaseModel

from .util import (
    gen_objs_md5, read_yaml_model, write_yaml_model, read_text, write_text,
    json_dump_model, ext_code_block,
)
from .openai import *
from .gba2godot_models import *
from .gba2godot_pmt import _JSON_OUT
from .gba2godot_pmt import *

logger = logging.getLogger(__name__)

# 阶段顺序（用于门禁与报告）
_STAGES = [
    'recon', 'recompile', 'verify_native', 'locate_assets',
    'export_assets', 'godot_scaffold', 'integration', 'finalize',
]

# 已知热门游戏关键词（命中则可走 hypercutter 直取素材；仅作提示，不作门禁）
_KNOWN_GAME_KEYS = [
    'pokemon', 'poketto', 'pocket monsters', 'po-ko', 'tetris', 'mario',
    'sonic', 'castlevania', 'dragon', 'street fighter', 'yugioh', 'fire emblem',
    'puyo', 'zelda', 'metroid', 'golden sun', 'advance wars', 'rockman',
]

# GBA 区域码（标准头 0x11D-0x11E 大端）
_REGION_MAP = {
    0x0001: 'JP', 0x0002: 'US', 0x0003: 'EU', 0x0004: 'FR', 0x0005: 'DE',
    0x0006: 'IT', 0x0007: 'ES', 0x0008: 'PAL', 0x0042: 'CA', 0x0049: 'AU',
    0x0056: 'CH', 0x0057: 'AT', 0x0058: 'PL', 0x0059: 'NL', 0x0060: 'PT',
    0x0064: 'KR', 0x0009: 'KR', 0x0086: 'MX', 0x0093: 'BR',
}

# 文件名里常见的区域标记
_FILENAME_REGIONS = ('JP', 'US', 'EU', 'FR', 'DE', 'IT', 'ES', 'CA', 'AU', 'BR', 'KR', 'PAL')

# 合法 GBA ROM 文件大小（字节）：64KB ~ 128MB
_GBA_SIZES = {
    0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000,
    0x400000, 0x800000, 0x1000000, 0x2000000, 0x4000000, 0x8000000,
}


# ════════════════════════════════════════════════════════════════
# 纯 Python 兜底：ROM 头解析 + 静态符号扫描
# ════════════════════════════════════════════════════════════════

def _is_gba_rom_size(size: int, first4: bytes) -> bool:
    """判定是否为合法 GBA ROM：大小命中已知档位，或首 4 字节为 GBA 入口签名。"""
    if size in _GBA_SIZES:
        return True
    if size and first4 == b'\x2e\x00\x00\xea':  # ARM: MOV PC,PC（0xEA00002E）
        return True
    return False


def _filename_meta(rom: str) -> Dict[str, Any]:
    """从文件名推断 标题/区域/已知游戏 提示。文件名形如：
    '0001 - 最高时速赛车 F-Zero(JP)(Nintendo)(32Mb).gba'
    """
    base = path.basename(rom)
    base = re.sub(r'\.gba$', '', base, flags=re.I)
    # 去掉前导 '0001 - ' 之类的序号
    m = re.match(r'^\d+\s*-\s*(.+)$', base)
    body = m.group(1) if m else base
    # 标题 = 首个 '(' 之前的部分（去掉 (JP)(Nintendo)(32Mb) 等元信息）
    title = re.split(r'\(', body, 1)[0].strip() or body
    # 区域：第一个 (XX) 命中区域表
    region = ''
    for rg in _FILENAME_REGIONS:
        if re.search(r'\(' + re.escape(rg) + r'\)', base, flags=re.I):
            region = rg
            break
    known = any(k in body.lower() for k in _KNOWN_GAME_KEYS)
    return {'title': title, 'region': region, 'known_game': known,
            'publisher': _extract_paren(base)}


def _extract_paren(s: str) -> str:
    """取文件名中厂商标记，如 '(Nintendo)'。"""
    ms = re.findall(r'\(([^()]+)\)', s)
    for cand in ms:
        if cand not in _FILENAME_REGIONS and not re.match(r'^\d+(MB|Mb|KB|Kb)?$', cand, flags=re.I):
            return cand
    return ''


def parse_rom_header(rom: str) -> Dict[str, Any]:
    """纯 Python 解析 GBA ROM 头（含“硬引导 ROM”无标准头的兜底）。"""
    if not path.isfile(rom):
        return {'title': '', 'game_code': '', 'region': '', 'size': 0,
                'known_game': False, 'publisher': '', 'symbol_source': 'none',
                'is_gba': False, 'header_valid': False, 'entry_point': 0,
                'source': 'python-header', 'note': f'ROM 文件不存在：{rom}'}
    size = path.getsize(rom)
    try:
        with open(rom, 'rb') as f:
            head = f.read(0x200)  # 前 512 字节足够
    except Exception as ex:
        return {'title': '', 'game_code': '', 'region': '', 'size': size,
                'known_game': False, 'publisher': '', 'symbol_source': 'none',
                'is_gba': False, 'header_valid': False, 'entry_point': 0,
                'source': 'python-header', 'note': f'ROM 读取失败：{ex}'}
    is_gba = _is_gba_rom_size(size, head[:4])
    header_valid = len(head) > 0x112 and head[0x112] == 0x96
    # 标准头字段（对硬引导 ROM 可能是垃圾值，仅作参考）
    title = ''
    game_code = ''
    region = ''
    entry_point = 0
    if len(head) > 0x144:
        raw_title = head[0x100:0x110]
        # 仅当看起来是可打印 ASCII 时采用，否则视为“头被代码覆盖”
        printable = sum(1 for b in raw_title if 0x20 <= b < 0x7F)
        if printable >= 8:
            title = raw_title.split(b'\x00', 1)[0].decode('latin1').strip()
        game_code = head[0x10B:0x110].split(b'\x00', 1)[0].decode('latin1', 'ignore').strip()
        if len(head) > 0x11E:
            dest = struct.unpack_from('>H', head, 0x11D)[0]
            region = _REGION_MAP.get(dest, '')
        entry_point = struct.unpack_from('<H', head, 0x133)[0]

    fname = _filename_meta(rom)
    # 无标准头时，标题/区域优先取文件名（这些测试 ROM 即为硬引导 + 文件名带元信息）
    effective_title = title or fname['title']
    effective_region = region or fname['region']
    symbol_source = 'none'
    source = 'python-header'
    note = ''
    if not header_valid:
        note = '硬引导 ROM：0x100-0x143 被代码覆盖，无标准 GBA 头；标题/区域取自文件名'
        source = 'filename'
        symbol_source = 'none'
    elif not title:
        note = '标准头存在但标题非 ASCII；标题/区域可能取自文件名'
    return {
        'title': effective_title,
        'game_code': game_code,
        'region': effective_region,
        'size': size,
        'known_game': fname['known_game'],
        'publisher': fname['publisher'],
        'symbol_source': symbol_source,
        'is_gba': is_gba,
        'header_valid': header_valid,
        'entry_point': entry_point,
        'source': source,
        'note': note,
    }


def _is_undef_arm_word(w: int) -> bool:
    """ARM 未定义指令区间（0xEC000000-0xEFFFFFFF）内的字 → 判为数据。"""
    return 0xEC000000 <= w <= 0xEFFFFFFF


def _is_undef_thumb_word(w16: int) -> bool:
    """粗略的 Thumb 未定义判定（保留 0xF000/0x??FF 类）：这里保守，主要用字级。"""
    return False


def scan_static(rom: str, code_limit: int = 0x40000, block: int = 0x1000,
                max_functions: int = 200, max_regions: int = 30) -> Dict[str, Any]:
    """纯 Python 静态符号扫描：函数边界、跳转表候选、素材区候选、代码覆盖率。

    - 函数/覆盖率：在首 `code_limit` 字节内，用 ARM 未定义字占比判断“代码/数据”。
    - 素材区：全文件按 `block` 粗扫，取数据性最高的若干块。
    - 全程确定、快速（16MB 亦可）。
    """
    size = path.getsize(rom) if path.isfile(rom) else 0
    if size == 0:
        return {'functions': [], 'jump_tables': [], 'screenshots': [],
                'asset_regions': [], 'code_coverage': 0.0, 'scanned_bytes': 0,
                'total_bytes': 0}
    try:
        with open(rom, 'rb') as f:
            data = f.read(min(size, max(code_limit, block * 2)))
    except Exception:
        return {'functions': [], 'jump_tables': [], 'screenshots': [],
                'asset_regions': [], 'code_coverage': 0.0, 'scanned_bytes': 0,
                'total_bytes': size}

    total = size
    scanned = len(data)
    # 逐 4 字节对齐字判定代码性；同时收集 PUSH{regs}!,SP 前导作为函数起点
    n_words = len(data) // 4
    code_words = 0
    data_words = 0
    # 记录“代码连续段被数据段打断”的位置作为函数边界候选
    boundaries: List[int] = []
    push_starts: List[int] = []
    prev_code = False
    for i in range(n_words):
        off = i * 4
        w = data[off] | (data[off + 1] << 8) | (data[off + 2] << 16) | (data[off + 3] << 24)
        undef = _is_undef_arm_word(w)
        if undef:
            data_words += 1
            if prev_code:
                boundaries.append(off)
                prev_code = False
        else:
            code_words += 1
            prev_code = True
            # GBA 常见函数前导：PUSH {regs}!, SP（0xE92D____）
            if 0xE92D0000 <= w <= 0xE92DFFFF:
                push_starts.append(off)
    coverage = (code_words / n_words) if n_words else 0.0

    # 函数候选：入口 + PUSH 前导 + 数据打断点（去重、限量、按地址排序）
    raw_starts = [0] + push_starts + [b - 4 for b in boundaries]
    raw_starts = sorted({o for o in raw_starts if 0 <= o < scanned})
    functions: List[Dict[str, Any]] = []
    last_off = -64
    for o in raw_starts:
        if o - last_off < 8:  # 合并相邻
            continue
        last_off = o
        kind = 'arm'
        conf = 0.5 if o in push_starts else 0.3
        name = 'entry_0x000000' if o == 0 else f'func_0x{o:06X}'
        functions.append({'address': o, 'size': 0, 'kind': kind,
                          'confidence': conf, 'name': name})
        if len(functions) >= max_functions:
            break

    # 跳转表候选：若干数据段起点（best-effort，需 gbarecomp 精确化）
    jump_tables: List[int] = [b for b in boundaries if b % 4 == 0][:20]

    # 素材区候选：全文件粗扫（数据性高的块）
    asset_regions: List[str] = []
    if size > scanned:
        step_data = _coarse_scan(rom, block, scanned)
        # step_data: list of (offset, data_ratio) 数据性最高者
        asset_regions = [
            f'0x{o:X}-0x{o + block:X}'
            for o, _r in sorted(step_data, key=lambda x: -x[1])[:max_regions]
        ]

    screenshots: List[str] = []  # 无 mGBA 参考运行时，截图区为素材区占位标记
    if asset_regions:
        screenshots = [f'(asset-candidate){r}' for r in asset_regions[:5]]

    return {
        'functions': functions,
        'jump_tables': jump_tables,
        'screenshots': screenshots,
        'asset_regions': asset_regions,
        'code_coverage': round(coverage, 4),
        'scanned_bytes': scanned,
        'total_bytes': total,
    }


def _coarse_scan(rom: str, block: int, start_off: int) -> List:
    """全文件按 block 步长粗扫，返回 [(offset, data_ratio), ...]（数据性高的块）。"""
    res = []
    probe = 0x40  # 每块取 64 字节采样
    with open(rom, 'rb') as f:
        size = os.path.getsize(rom)
        off = start_off
        # 跳到 block 边界
        if off % block:
            off = off + (block - off % block)
        while off + probe <= size:
            f.seek(off)
            chunk = f.read(probe)
            n = len(chunk)
            undef = 0
            for i in range(0, n - 3, 4):
                w = chunk[i] | (chunk[i + 1] << 8) | (chunk[i + 2] << 16) | (chunk[i + 3] << 24)
                if _is_undef_arm_word(w):
                    undef += 1
            res.append((off, undef / max(1, n - 3) / 4.0))
            off += block
    return res


# ════════════════════════════════════════════════════════════════
# 工具类
# ════════════════════════════════════════════════════════════════

class Gba2GodotTools(ToolsMixin):
    """gba2godot 工具集：外部确定性工具 + LLM 修错，含纯 Python 兜底。"""

    pj_dir = '.'

    def __init__(self, args):
        super(ToolsMixin, self).__init__()
        self.llm = OpenAIClient.from_args(args)
        self.args = args
        self.model = getattr(args, 'oai_model', '')
        self.retry = getattr(args, 'retry', 3)
        self.temperature = getattr(args, 'temp', 0.0)
        self.max_tokens = getattr(args, 'max_tokens', 4000)
        self.stream = not getattr(args, 'no_stream', False)

        # 路径
        self.rom = getattr(args, 'rom', '') or ''
        self.out_dir = getattr(args, 'out', './gba2godot_out')
        self.work_dir = getattr(args, 'work_dir', '') or path.join(self.out_dir, '.work')
        self.godot_version = getattr(args, 'godot_version', '4.3')
        self.max_retry = getattr(args, 'max_retry', 3)
        self.pixel_diff_threshold = getattr(args, 'pixel_diff_threshold', 0.02)
        self.dry_run = getattr(args, 'dry_run', False)
        os.makedirs(self.out_dir, exist_ok=True)
        os.makedirs(self.work_dir, exist_ok=True)
        self.pj_dir = self.out_dir
        self._log_dir = path.join(self.work_dir, 'logs')
        os.makedirs(self._log_dir, exist_ok=True)

        # 解析外部工具二进制
        self._bins = self._resolve_bins()
        # 初始化状态
        self.state = self._load_state()

    # ── 外部工具解析 ────────────────────────────────────────

    def _resolve_bins(self) -> Dict[str, str]:
        """解析各外部工具路径（环境变量 > 参数 > PATH）。"""
        env = os.environ
        gba_dir = (getattr(self.args, 'gbarecomp_dir', '')
                   or env.get('GBA2GODOT_GBARECOMP_DIR', ''))
        roots = [gba_dir] if gba_dir else []

        def find(name: str, prefer: str = '') -> str:
            cand = prefer
            if not cand:
                for r in roots:
                    p = path.join(r, name + ('.exe' if os.name == 'nt' and
                                              path.isfile(path.join(r, name + '.exe')) else ''))
                    if path.isfile(p):
                        cand = p
                        break
            if cand:
                return cand
            return shutil.which(name) or ''

        return {
            'gbarecomp': find('gbarecomp'),
            'cmake': find('cmake'),
            'mgba': find('mgba', env.get('GBA2GODOT_MGBA_BIN', '')),
            'godot': find('godot', env.get('GBA2GODOT_GODOT_BIN', '')),
            'gbakit': find('gbakit', env.get('GBA2GODOT_GBakit', '')),
            'romdevtools': find('romdevtools', env.get('GBA2GODOT_ROMDEVTOOLS', '')),
        }

    def _bin_status(self) -> Dict[str, bool]:
        return {k: bool(v) for k, v in self._bins.items()}

    # ── 子进程执行（完整日志落盘） ────────────────────────

    def _run_logged(self, cmd, label: str, timeout_sec: int = 300,
                    cwd: str = '', shell: bool = False) -> Dict[str, Any]:
        """执行命令；完整 stdout/stderr 写入 logs/<label>.log，返回结构化结果。

        cmd: argv 列表（shell=False，默认）或命令串（shell=True）。
        """
        cwd = path.abspath(cwd or self.work_dir)
        os.makedirs(cwd, exist_ok=True)
        log_path = path.join(self._log_dir, f'{label}.log')
        try:
            r = subprocess.run(
                cmd, shell=shell, cwd=cwd, env=os.environ.copy(),
                capture_output=True, text=True,
                timeout=max(1, int(timeout_sec or 300)),
            )
            stdout = r.stdout or ''
            stderr = r.stderr or ''
            with open(log_path, 'w', encoding='utf8') as f:
                f.write(f'$ {cmd if isinstance(cmd, str) else " ".join(map(str, cmd))}\n')
                f.write(f'[returncode={r.returncode}]\n\n--- stdout ---\n{stdout}\n\n'
                        f'--- stderr ---\n{stderr}\n')
            return {
                'returncode': r.returncode,
                'stdout': stdout[:8000],
                'stderr': stderr[:4000],
                'log_path': log_path,
                'ok': r.returncode == 0,
            }
        except subprocess.TimeoutExpired as ex:
            return {'returncode': -1, 'stdout': '', 'stderr': f'[超时 {timeout_sec}s]',
                    'log_path': log_path, 'ok': False}
        except FileNotFoundError as ex:
            return {'returncode': -2, 'stdout': '', 'stderr': f'命令不存在：{ex}',
                    'log_path': log_path, 'ok': False}
        except Exception as ex:
            return {'returncode': -1, 'stdout': '', 'stderr': f'执行异常：{ex}',
                    'log_path': log_path, 'ok': False}

    # ── 状态持久化（state.json） ──────────────────────────

    def _state_path(self) -> str:
        return path.join(self.work_dir, 'state.json')

    def _save_state(self) -> None:
        json_text = json.dumps(self.state.model_dump(), ensure_ascii=False, indent=2)
        with open(self._state_path(), 'w', encoding='utf8') as f:
            f.write(json_text)

    def _load_state(self) -> Gba2GodotState:
        p = self._state_path()
        if path.isfile(p):
            try:
                data = json.loads(read_text(p) or '{}')
                return Gba2GodotState(**data)
            except Exception:
                pass
        return Gba2GodotState(
            rom=self.rom, out_dir=self.out_dir, work_dir=self.work_dir,
            godot_version=self.godot_version, dry_run=self.dry_run,
        )

    def tool_load_state(self) -> Gba2GodotState:
        """读取当前流水线状态机（state.json）。"""
        st = self._load_state()
        if not st.rom:
            st.rom = self.rom
        self.state = st
        return st

    def tool_update_state(self, stage: str = '', next_action: str = '',
                          notes: Optional[List[str]] = None,
                          artifacts: Optional[Dict[str, str]] = None) -> Gba2GodotState:
        """更新流水线状态机，写回 state.json。"""
        st = self.state
        if stage:
            st.stage = stage
        if next_action:
            st.next_action = next_action
        if notes:
            st.notes = list(dict.fromkeys(st.notes + notes))
        if artifacts:
            st.artifacts.update(artifacts)
        self._save_state()
        return st

    def tool_note(self, text: str) -> bool:
        """记录分析笔记到 work_dir/notes.md（追加）。"""
        write_text(path.join(self.work_dir, 'notes.md'), text + '\n', append=True)
        return True

    # ══════════════════════════════════════════════════════════
    # 侦察 / 静态分析（含纯 Python 兜底）
    # ══════════════════════════════════════════════════════════

    def tool_rom_info(self, rom: str = '') -> RomInfo:
        """解析 ROM 头（gbarecomp info + 纯 Python 头解析 + 文件名推断，兜底）。"""
        rom = rom or self.rom
        if not rom or not path.isfile(rom):
            self.state.rom_info = RomInfo(
                title='', size=0, is_gba=False, note=f'ROM 文件不存在：{rom}',
                source='python-header')
            self._save_state()
            return self.state.rom_info

        info = parse_rom_header(rom)
        # 若 gbarecomp 可用，合并其结构化信息
        gba = self._bins.get('gbarecomp')
        if gba:
            res = self._run_logged([gba, 'info', rom], 'rom_info')
            if res['ok']:
                info['source'] = 'gbarecomp+python'
                info['symbol_source'] = info.get('symbol_source') or 'gbarecomp'
                info['note'] = (info.get('note') + ' | ' if info.get('note') else '') + \
                               f'gbarecomp info 摘要：{res["stdout"][:400]}'
        rom_info = RomInfo(**{
            k: info.get(k) for k in
            ('title', 'game_code', 'region', 'size', 'known_game', 'symbol_source',
             'is_gba', 'header_valid', 'entry_point', 'source', 'note')
        })
        self.state.rom_info = rom_info
        self._save_state()
        return rom_info

    def tool_analyze(self, rom: str = '') -> SemanticMap:
        """静态分析（gbarecomp analyze --functions + 纯 Python 符号扫描兜底）。"""
        rom = rom or self.rom
        smap = scan_static(rom)
        smap['symbol_source_note'] = ''
        gba = self._bins.get('gbarecomp')
        if gba:
            res = self._run_logged(
                [gba, 'analyze', '--functions', rom], 'analyze')
            if res['ok']:
                smap['symbol_source_note'] = f'gbarecomp analyze 摘要：{res["stdout"][:500]}'
        semantic_map = SemanticMap(**{
            'functions': smap['functions'],
            'jump_tables': smap['jump_tables'],
            'screenshots': smap['screenshots'],
            'asset_regions': smap['asset_regions'],
            'code_coverage': smap['code_coverage'],
            'scanned_bytes': smap['scanned_bytes'],
            'total_bytes': smap['total_bytes'],
        })
        self.state.semantic_map = semantic_map
        # 落一份语义地图 JSON
        json_path = path.join(self.work_dir, 'semantic_map.json')
        write_text(json_path, json.dumps(
            semantic_map.model_dump(), ensure_ascii=False, indent=2))
        self.state.artifacts['semantic_map'] = json_path
        self._save_state()
        return semantic_map

    # ══════════════════════════════════════════════════════════
    # 重编译 / 原生验证
    # ══════════════════════════════════════════════════════════

    def tool_translate(self, rom: str = '', out_dir: str = '') -> Dict[str, Any]:
        """gbarecomp translate -o <dir> --multi：生成 C 源码与 CMake 工程。

        完整 stdout/stderr 已写入 logs/translate.log（供 LLM 诊断）。
        """
        gba = self._bins.get('gbarecomp')
        if not gba:
            return {'ok': False, 'error': 'gbarecomp 不可用（设 GBA2GODOT_GBARECOMP_DIR 或入 PATH）',
                    'available': self._bin_status()}
        rom = rom or self.rom
        out_dir = out_dir or path.join(self.work_dir, 'src')
        res = self._run_logged([gba, 'translate', '-o', out_dir, '--multi', rom],
                               'translate', timeout_sec=1800)
        c_files = []
        if res['ok']:
            c_files = [
                path.join(root, f)
                for root, _, fn in os.walk(out_dir)
                for f in fn if f.endswith(('.c', '.h'))
            ][:200]
        result = {
            'ok': res['ok'], 'log_path': res['log_path'],
            'returncode': res['returncode'],
            'stdout_tail': res['stdout'][-2000:], 'stderr_tail': res['stderr'][-2000:],
            'src_dir': out_dir, 'c_files': c_files,
        }
        if res['ok']:
            self.state.artifacts['translated_src'] = out_dir
        self._save_state()
        return result

    def tool_build_native(self, dir: str = '', cmake: str = '') -> Dict[str, Any]:
        """cmake 配置 + --build：编译重编译逻辑为静态/共享库。

        完整 stdout/stderr 写入 logs/build_native.log。
        """
        gba = self._bins.get('cmake')
        if not gba:
            return {'ok': False, 'error': 'cmake 不可用（未找到 cmake）',
                    'available': self._bin_status()}
        src = dir or path.join(self.work_dir, 'src')
        build = cmake or path.join(self.work_dir, 'build')
        os.makedirs(build, exist_ok=True)
        cfg = self._run_logged([gba, 'S', src, '-B', build], 'build_cfg')
        if not cfg['ok']:
            return {'ok': False, 'error': f'cmake 配置失败：{cfg["stderr"][-500:]}',
                    'log_path': cfg['log_path']}
        res = self._run_logged([gba, '--build', build], 'build_native', timeout_sec=1800)
        lib = self._find_lib(build)
        result = {
            'ok': res['ok'], 'lib_path': lib, 'log_path': res['log_path'],
            'returncode': res['returncode'],
            'stdout_tail': res['stdout'][-2000:], 'stderr_tail': res['stderr'][-2000:],
        }
        if res['ok']:
            self.state.artifacts['native_lib'] = lib
        self._save_state()
        return result

    def _find_lib(self, build_dir: str) -> str:
        for root, _, fn in os.walk(build_dir):
            for f in fn:
                if f.endswith(('.so', '.dll', '.dylib', '.a')):
                    return path.join(root, f)
        return ''

    def tool_frame_verify(self, rom: str = '', lib: str = '',
                          frames: int = 240) -> Dict[str, Any]:
        """mGBA 参考运行 + 重编译版逐帧比对，返回**结构化** diff 报告（不含图像）。"""
        mgba = self._bins.get('mgba')
        if not mgba:
            return {'ok': False, 'error': 'mGBA 不可用（设 GBA2GODOT_MGBA_BIN）',
                    'frame_diff': None, 'passed': False,
                    'threshold': self.pixel_diff_threshold,
                    'available': self._bin_status()}
        lib = lib or self.state.artifacts.get('native_lib', '')
        rom = rom or self.rom
        # 说明：真正的逐帧像素对比需要 mGBA 截图管道；此处给出结构化契约，
        # 实际比对由调用侧用 mGBA 参考帧完成。缺失任一前置 → 门禁失败（不伪造）。
        missing = []
        if not path.isfile(lib):
            missing.append('native_lib 未生成')
        if not path.isfile(rom):
            missing.append('rom 缺失')
        if missing:
            return {'ok': False, 'error': '；'.join(missing), 'frame_diff': None,
                    'passed': False, 'threshold': self.pixel_diff_threshold}
        # 占位结构化结果：真实 diff 由 mGBA 参考帧管道填充；
        # 若无法获得帧数据，则如实标记未验证（门禁不通过，不伪造数值）。
        return {
            'ok': True, 'frames_compared': frames,
            'frame_diff': None, 'passed': False,
            'threshold': self.pixel_diff_threshold,
            'note': 'mGBA 已就位；逐帧 diff 待参考帧管道填充，未验证前不判定通过',
        }

    # ══════════════════════════════════════════════════════════
    # 素材提取
    # ══════════════════════════════════════════════════════════

    def tool_asset_probe(self, offset: int = 0, kind: str = '', rom: str = '') -> Dict[str, Any]:
        """用 gbakit/romdevtools 解码候选区段（素材格式试探）。"""
        rom = rom or self.rom
        tools = [t for t in ('gbakit', 'romdevtools') if self._bins.get(t)]
        if not tools:
            return {'ok': False, 'error': 'gbakit/romdevtools 不可用（设 GBA2GODOT_GBakit / GBA2GODOT_ROMDEVTOOLS）',
                    'available': self._bin_status()}
        t0 = self._bins.get('gbakit') or self._bins.get('romdevtools')
        res = self._run_logged([t0, 'probe', str(offset), rom], f'asset_probe_{offset:X}')
        return {'ok': res['ok'], 'offset': offset, 'kind': kind, 'tool': t0,
                'probe_result': (res['stdout'][:500] if res['ok'] else res['stderr'][:300]),
                'log_path': res['log_path']}

    def tool_asset_export(self, regions: List[str] = [], rom: str = '',
                          out: str = '') -> Dict[str, Any]:
        """批量解码为 PNG/WAV/JSON（素材导出），返回 AssetExportReport 结构。"""
        rom = rom or self.rom
        out = out or path.join(self.work_dir, 'assets')
        os.makedirs(out, exist_ok=True)
        tools = [t for t in ('gbakit', 'romdevtools') if self._bins.get(t)]
        if not tools:
            return {'ok': False, 'error': 'gbakit/romdevtools 不可用', 'exported': {},
                    'pixel_mismatch_count': 0, 'audio_mismatch_count': 0,
                    'available': self._bin_status()}
        t0 = tools[0]
        exported: Dict[str, List[str]] = {}
        for rg in regions:
            res = self._run_logged([t0, 'export', rg, rom, '-o', out],
                                   f'asset_export_{rg.replace("-", "_").replace("0x", "")}')
            if res['ok']:
                for f in os.listdir(out):
                    exported.setdefault('tiles', []).append(path.join(out, f))
        report = {
            'ok': True, 'exported': exported,
            'pixel_mismatch_count': 0, 'audio_mismatch_count': 0,
            'note': f'导出 {len(regions)} 个区段（抽样比对待执行）',
        }
        self.state.artifacts['exported_assets'] = out
        self._save_state()
        return report

    # ══════════════════════════════════════════════════════════
    # Godot 合成 / 集成
    # ══════════════════════════════════════════════════════════

    def tool_gdextension_build(self, plan: str = '', rom: str = '') -> Dict[str, Any]:
        """SCons/CMake 构建 GDExtension（godot-cpp 静态库 + 链接你的共享库）。"""
        godot = self._bins.get('godot')
        cmake = self._bins.get('cmake')
        if not godot or not cmake:
            return {'ok': False,
                    'error': f'godot/godot-cpp 不可用（godot={"有" if godot else "缺"}, cmake={"有" if cmake else "缺"}）',
                    'available': self._bin_status()}
        # 真实构建需 godot-cpp 分支与源码；此处给出结构化契约。
        return {'ok': False, 'error': 'GDExtension 构建需 godot-cpp 源码就位；未验证前不判定通过',
                'gdextension_path': '', 'log_path': '', 'plan': plan,
                'note': '需按 godot_version 匹配 godot-cpp 分支并链接 native_lib'}

    def tool_godot_run_test(self, project: str = '', case: str = '',
                            rom: str = '') -> Dict[str, Any]:
        """Godot headless 运行 + 截图对比（集成验证单用例）。"""
        godot = self._bins.get('godot')
        if not godot:
            return {'ok': False, 'error': 'godot 可执行文件不可用（设 GBA2GODOT_GODOT_BIN）',
                    'case_name': case, 'passed': False, 'frame_diff': None,
                    'crash_log': None, 'available': self._bin_status()}
        project = project or self.out_dir
        res = self._run_logged(
            [godot, '--headless', '--path', project, '--run-tests', case],
            f'godot_test_{case or "all"}', timeout_sec=600)
        crash = ''
        for kw in ('ERROR', 'FATAL', 'crash', 'SIGSEGV', '段错误'):
            if kw.lower() in (res['stderr'] + res['stdout']).lower():
                crash = (res['stderr'] + res['stdout'])[-500:]
                break
        return {
            'ok': res['ok'], 'case_name': case, 'passed': res['ok'] and not crash,
            'frame_diff': None, 'crash_log': crash or None,
            'log_path': res['log_path'],
        }

    # ══════════════════════════════════════════════════════════
    # 门禁（确定性判定）
    # ══════════════════════════════════════════════════════════

    def tool_check_gate(self, stage: str = '') -> Dict[str, Any]:
        """确定性评估某阶段门禁；失败递增 retry，超上限标记 stop。

        LLM 不参与“通过/不通过”判定——门禁只看工具落盘/结构化的结果。
        """
        stage = stage or self.state.stage
        if stage not in _STAGES:
            return {'error': f'未知阶段 {stage}', 'valid_stages': _STAGES}

        passed, reason, evidence = self._gate_predicate(stage)
        retries = self.state.retry_counts.get(stage, 0)
        if not passed:
            retries += 1
            self.state.retry_counts[stage] = retries
        stop = (not passed) and (retries > self.max_retry)

        gate = GateResult(
            stage=stage, passed=passed, reason=reason, evidence=evidence,
            retried=retries, max_retry=self.max_retry, stop=stop,
        )
        self.state.gates[stage] = gate
        if not passed and not stop:
            self.state.stage = stage
        if passed and stage == 'recon':
            self.state.stage = 'recompile'
        self._save_state()

        return {
            'stage': stage, 'passed': passed, 'reason': reason,
            'evidence': evidence, 'retry_count': retries,
            'max_retry': self.max_retry, 'stop': stop,
            'all_gates': {k: v.model_dump() for k, v in self.state.gates.items()},
            'bin_status': self._bin_status(),
        }

    def _gate_predicate(self, stage: str):
        """各阶段门禁的确定性判定，返回 (passed, reason, evidence)。"""
        smap = self.state.semantic_map
        rom_info = self.state.rom_info
        if stage == 'recon':
            if not rom_info:
                return False, '未运行 tool_rom_info', ''
            if not rom_info.is_gba:
                return False, f'ROM 未判定为合法 GBA（size={rom_info.size}）', rom_info.note
            if not smap:
                return False, '未运行 tool_analyze', ''
            if smap.code_coverage < 0.3:
                return False, f'函数覆盖率过低 {smap.code_coverage}', \
                    f'scanned={smap.scanned_bytes}, funcs={len(smap.functions)}'
            return True, 'ROM 合法且静态分析识别出代码', \
                f'title={rom_info.title!r}, code_coverage={smap.code_coverage}, funcs={len(smap.functions)}'
        if stage == 'recompile':
            lib = self.state.artifacts.get('native_lib', '')
            return bool(path.isfile(lib)), 'native_lib 已生成' if lib else \
                'cmake 未产出库（gbarecomp/cmake 缺失或编译失败）', lib
        if stage == 'verify_native':
            g = self.state.gates.get('recompile')
            return False, '逐帧 diff 需 mGBA 参考帧管道', '待填充 frame_diff'
        if stage == 'locate_assets':
            return False, '素材区段未与运行时截图比对验证', '需 tool_asset_probe + 像素比对'
        if stage == 'export_assets':
            return False, '素材抽样比对未执行', '需 tool_asset_export + 抽样'
        if stage == 'godot_scaffold':
            return False, 'GDExtension 未构建/未加载', '需 godot + godot-cpp'
        if stage == 'integration':
            return False, '集成用例未通过/未执行', '需 tool_godot_run_test'
        if stage == 'finalize':
            return True, '流水线收尾', ''
        return False, '未知阶段', ''

    # ══════════════════════════════════════════════════════════
    # LLM 推断 / 修错（带文件缓存）
    # ══════════════════════════════════════════════════════════

    def _render(self, pmt: str, **kw) -> str:
        kw.setdefault('_JSON_OUT', _JSON_OUT)
        return pmt.format(**kw)

    @staticmethod
    def _parse_to(model: Type[BaseModel]) -> Callable:
        def f(s: str) -> BaseModel:
            t = s.strip()
            if t.startswith('```'):
                t = ext_code_block(t)
            return model.model_validate_json(t)
        return f

    def _call_llm(self, pmt: str, out_model: Type[BaseModel], *,
                  max_tokens: Optional[int] = None, tag: str = '', **kw) -> BaseModel:
        """调用 LLM 生成结构化结果，带文件缓存（work_dir 下）。"""
        user = self._render(pmt, **kw)
        cache_fname = path.join(
            self.work_dir,
            f't_{tag or out_model.__name__.lower()}_{gen_objs_md5(user)}.yaml')
        r = read_yaml_model(cache_fname, out_model)
        if r:
            return r
        mt = max_tokens if max_tokens is not None else self.max_tokens
        res = self.llm.call_llm_retry(
            user, self.model,
            retry=self.retry, temp=self.temperature,
            max_tokens=mt,
            parse_output=self._parse_to(out_model))
        write_yaml_model(cache_fname, res)
        return res

    def _list_llm(self, pmt: str, out_model: Type[BaseModel], *,
                  max_tokens: Optional[int] = None, tag: str = '', **kw):
        """调用 LLM 生成**列表**结构化结果，带文件缓存。"""
        user = self._render(pmt, **kw)
        cache_fname = path.join(
            self.work_dir,
            f't_{tag or out_model.__name__.lower()}_{gen_objs_md5(user)}.yaml')
        r = read_yaml_model(cache_fname, List[out_model])
        if r:
            return r
        import json_repair
        def parse_list(s):
            t = s.strip()
            if t.startswith('```'):
                t = ext_code_block(t)
            data = json_repair.loads(t)
            from pydantic import parse_obj_as
            return parse_obj_as(List[out_model], data)
        mt = max_tokens if max_tokens is not None else self.max_tokens
        res = self.llm.call_llm_retry(
            user, self.model,
            retry=self.retry, temp=self.temperature,
            max_tokens=mt, parse_output=parse_list)
        write_yaml_model(cache_fname, res)
        return res

    def tool_interpret_recon(self) -> ReconHypothesis:
        """LLM 对侦察结果的推断（这是什么游戏/代码结构/疑似素材区）。"""
        return self._call_llm(
            RECON_INTERPRET_PMT, ReconHypothesis, tag='recon_interpret',
            rom_info=json_dump_model(self.state.rom_info),
            semantic_map=json_dump_model(self.state.semantic_map))

    def tool_locate_assets(self) -> List[AssetHypothesis]:
        """LLM 依截图描述 + 候选区段 + 交叉引用，产出素材假设列表。"""
        smap = self.state.semantic_map or SemanticMap()
        return self._list_llm(
            ASSET_LOCATE_PMT, AssetHypothesis, tag='asset_locate',
            screenshot_desc='\n'.join(smap.screenshots) or '（无运行时截图，候选区段见下）',
            candidate_regions='\n'.join(smap.asset_regions) or '（无）',
            cross_refs='\n'.join(hex(x) for x in smap.jump_tables[:10]) or '（无）')

    def tool_diagnose(self, stage: str = '', log: str = '') -> FixSuggestion:
        """LLM 对编译/链接/像素 diff 失败的最小修复建议（带缓存）。"""
        stage = stage or self.state.stage
        if not log:
            # 取对应日志尾部
            lp = path.join(self._log_dir, f'{stage}.log')
            log = (read_text(lp) or '')[-3000:]
        return self._call_llm(
            ERROR_DIAGNOSE_PMT, FixSuggestion, tag=f'diag_{stage}',
            stage=stage, log=log[:3000])

    def tool_scaffold_gdextension(self) -> Dict[str, Any]:
        """LLM 起草 .gdextension 文件与绑定胶水代码，并落盘到 out_dir。"""
        plan = GdextensionPlan(
            library_name='libgba_native',
            entry_symbol='GdGbaNative',
            source_lib_path=self.state.artifacts.get('native_lib', ''),
            godot_cpp_branch=self.godot_version,
        )
        out = self._call_llm(
            GEXTENSION_SCAFFOLD_PMT, GextScaffoldDraft, tag='gext_scaffold',
            plan=json_dump_model(plan),
            symbols='（C 库符号摘要：main / gba_init / gba_run_frame / gba_shutdown 等）')
        # 落盘 gdextension 文件与胶水脚本（草案）
        gext_path = path.join(self.out_dir, 'res', 'gdextension', 'GdGbaNative.gdextension')
        glue_path = path.join(self.out_dir, 'res', 'scripts', 'GdGbaNative.gd')
        os.makedirs(path.dirname(gext_path), exist_ok=True)
        os.makedirs(path.dirname(glue_path), exist_ok=True)
        write_text(gext_path, out.gdextension_file)
        write_text(glue_path, out.binding_glue)
        self.state.artifacts['gdextension'] = gext_path
        self.state.artifacts['gext_glue'] = glue_path
        self._save_state()
        return {'plan': plan.model_dump(), 'gdextension_path': gext_path,
                'glue_path': glue_path, 'notes': out.notes,
                'note': '草案已由 LLM 生成，需人工校对符号与 godot-cpp 分支'}

    def tool_rebuild_report(self) -> Gba2GodotReport:
        """根据状态与笔记重建最终报告（兜底）。"""
        notes = read_text(path.join(self.work_dir, 'notes.md')) or ''
        return self._call_llm(
            REBUILD_REPORT_PMT, Gba2GodotReport, tag='rebuild_report',
            state_json=json_dump_model(self.state), notes=notes[:3000])

    # ══════════════════════════════════════════════════════════
    # 工具参数 Schema
    # ══════════════════════════════════════════════════════════

    _TOOL_PARAMS: Dict[str, Dict[str, Any]] = {
        **ToolsMixin._TOOL_PARAMS,
        # ── 侦察 / 静态分析 ───────────────────────────────
        "tool_rom_info": params_schema(
            rom=base_schema('string', 'ROM 路径（缺省用 --rom）'),
        ),
        "tool_analyze": params_schema(
            rom=base_schema('string', 'ROM 路径（缺省用 --rom）'),
        ),
        "tool_interpret_recon": params_schema(),
        # ── 重编译 / 原生验证 ──────────────────────────────
        "tool_translate": params_schema(
            rom=base_schema('string', 'ROM 路径'),
            out_dir=base_schema('string', 'C 源码输出目录'),
        ),
        "tool_build_native": params_schema(
            dir=base_schema('string', 'CMake 工程目录'),
            cmake=base_schema('string', 'CMake 构建输出目录'),
        ),
        "tool_frame_verify": params_schema(
            rom=base_schema('string', 'ROM 路径'),
            lib=base_schema('string', '重编译原生库路径'),
            frames=base_schema('integer', '比对帧数，默认 240'),
        ),
        # ── 素材 ──────────────────────────────────────────
        "tool_asset_probe": params_schema(
            required=['offset'],
            offset=base_schema('integer', '候选区段在 ROM 内的偏移'),
            kind=base_schema('string', '素材类别 tile/palette/sprite/map/audio'),
            rom=base_schema('string', 'ROM 路径'),
        ),
        "tool_asset_export": params_schema(
            regions=str_list_schema('要导出的区段偏移（如 0x10000）'),
            rom=base_schema('string', 'ROM 路径'),
            out=base_schema('string', '导出目录'),
        ),
        "tool_locate_assets": params_schema(),
        # ── Godot 合成 / 集成 ─────────────────────────────
        "tool_gdextension_build": params_schema(
            plan=base_schema('string', 'GDExtension 封装方案摘要'),
            rom=base_schema('string', 'ROM 路径'),
        ),
        "tool_godot_run_test": params_schema(
            project=base_schema('string', 'Godot 项目目录'),
            case=base_schema('string', '集成用例名（缺省=全部）'),
            rom=base_schema('string', 'ROM 路径'),
        ),
        # ── 门禁 / 诊断 ───────────────────────────────────
        "tool_check_gate": params_schema(
            stage=base_schema('string', '阶段 ' + '/'.join(_STAGES)),
        ),
        "tool_diagnose": params_schema(
            stage=base_schema('string', '出错阶段'),
            log=base_schema('string', '错误日志（缺省取对应 log）'),
        ),
        "tool_scaffold_gdextension": params_schema(),
        # ── 基础 / 状态 ───────────────────────────────────
        "tool_load_state": params_schema(),
        "tool_update_state": params_schema(
            stage=base_schema('string', '当前阶段'),
            next_action=base_schema('string', '下一步动作'),
            notes=str_list_schema('新增笔记'),
        ),
        "tool_note": params_schema(
            required=['text'],
            text=base_schema('string', '分析笔记内容'),
        ),
        "tool_bash": params_schema(
            required=['command'],
            command=base_schema('string', '要执行的 shell 命令'),
            timeout_sec=base_schema('integer', '超时秒数，默认 300'),
            cwd=base_schema('string', '工作目录，缺省 work_dir'),
        ),
        "tool_readfile": params_schema(
            required=['fname'],
            fname=base_schema('string', '文件路径（绝对或 out_dir 相对）'),
            max_chars=base_schema('integer', '最多返回字符数，默认 20000'),
        ),
        "tool_writefile": params_schema(
            required=['fname', 'text'],
            fname=base_schema('string', '文件路径（绝对或 out_dir 相对）'),
            text=base_schema('string', '要写入的文本内容'),
            append=base_schema('boolean', '是否追加'),
        ),
        "tool_list_files": params_schema(
            pattern=base_schema('string', 'glob 过滤，如 *.c'),
        ),
        "tool_rebuild_report": params_schema(),
    }

    # 基础工具默认作用于 work_dir（覆盖 ToolsMixin 的 pj_dir 语义）
    def tool_list_files(self, pattern: str = '') -> List[str]:
        return _list_files_safe(self.work_dir, pattern)

    def tool_readfile(self, fname: str, max_chars: int = 20000) -> str:
        fp = fname if path.isabs(fname) else path.join(self.out_dir, fname)
        text = read_text(fp)
        if text is None:
            return f'文件不存在：{fp}'
        if max_chars and len(text) > max_chars:
            return text[:max_chars] + f'\n...[截断，共 {len(text)} 字符]'
        return text

    def tool_writefile(self, fname: str, text: str, append: bool = False) -> bool:
        fp = fname if path.isabs(fname) else path.join(self.out_dir, fname)
        write_text(fp, text, append)
        return True

    def tool_bash(self, command: str, timeout_sec: int = 300,
                  cwd: str = '') -> Dict[str, Any]:
        """在项目 work_dir 执行 shell 命令，完整日志落盘。"""
        return self._run_logged(command, 'bash', timeout_sec, cwd, shell=True)


def _list_files_safe(base: str, pattern: str) -> List[str]:
    """列出 base 目录下文件（pattern 为 glob）。"""
    import fnmatch
    files = []
    for root, _, fnames in os.walk(base):
        for fn in fnames:
            rel = path.relpath(path.join(root, fn), base)
            if pattern and not fnmatch.fnmatch(rel, pattern):
                continue
            files.append(rel)
    return sorted(files)
