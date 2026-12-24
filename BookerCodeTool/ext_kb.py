# -*- coding: utf-8 -*-
"""ext-kb 子命令：从 Markdown 提取 JSON 知识库（schema 2.0）。

- 输入：单个 .md 文件或包含 .md 的目录（默认递归）。
- 输出：每个 Markdown 生成同源 JSON 知识库 <stem>.kb.json。
- 以 `KbEntry`（漏洞/技术条目）为一等实体，CVE 降为可选锚点；
  代码块三轨（原文/语义/可移植性），原文正文永不改写；
  派生代码独立轨道，默认关闭（--gen-translations）。
- 约束：不修改源 MD；不生成新 POC/EXP；不执行代码；不联网；只抽取原文明确事实。

命名转换：ext-kb → ext_kb。非开放工具循环型命令，故建 ext_kb_agent.py。
"""

import os
import re
import json
import hashlib
import logging
import traceback
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from tqdm import tqdm

from . import __version__
from .util import read_text, to_kebab, ngram_jaccard
from .ext_kb_pmt import EXT_KB_PROMPT_VERSION
from .ext_kb_models import (
    KbSource, KbExtractor, KbEntities, KbRelation,
    KbCodeBlock, KbChunk, KbWarning, KbStats, KbDocument,
    KbEntry, KbEntryDraft, KbDerivedCode, KbChunkExtraction,
)
from .ext_kb_agent import ExtKbAgent
from .openai import logger as oai_logger

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(name)s][%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

HEADING_RE = re.compile(r'^(#{1,6})\s+(.*)$')
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})\s*(\S*)')
VALID_SENS = ('public', 'internal', 'restricted')
VALID_PORTABILITY = ('native', 'needs_runtime', 'legacy_only', 'not_executable', 'unknown')
SCHEMA_VERSION = '2.0'

# 古早语言（代码块三轨可移植性判定与 code_blocks_legacy 统计）
LEGACY_LANGS = {
    'vbs', 'vba', 'bat', 'cmd', 'batch', 'dos',
    'ps1', 'powershell', 'csh', 'tcl',
}


# ─────────────────────────────────────────────────────────────
# 纯函数：分块与确定性代码块提取（可独立单测）
# ─────────────────────────────────────────────────────────────

def sha256_hex(text: str) -> str:
    return 'sha256:' + hashlib.sha256(text.encode('utf8')).hexdigest()


def find_code_blocks(lines: List[str]) -> List[Dict[str, Any]]:
    """确定性提取 fenced 代码块。返回 start/end(1-based 栅栏行)、language、正文与哈希。"""
    blocks = []
    i = 0
    n = len(lines)
    while i < n:
        m = FENCE_RE.match(lines[i])
        if not m:
            i += 1
            continue
        fence_char = m.group(1)[0]
        fence_len = len(m.group(1))
        lang = m.group(2)
        open_idx = i
        i += 1
        content: List[str] = []
        close_idx = n - 1
        while i < n:
            stripped = lines[i].strip()
            if stripped and set(stripped) == {fence_char} and len(stripped) >= fence_len:
                close_idx = i
                break
            content.append(lines[i])
            i += 1
        # 越过闭合栅栏（或越过未闭合的最后一行），避免把闭合栅栏当作新的开栅栏
        i += 1
        body = '\n'.join(content)
        blocks.append({
            'start': open_idx + 1,
            'end': close_idx + 1,
            'language': lang,
            'content': body,
            'content_hash': sha256_hex(body),
        })
    return blocks


def find_headings(lines: List[str]) -> List[Any]:
    """提取 ATX 标题（#~######），代码块内的伪标题忽略。返回 (line, level, title)。"""
    events = []
    i = 0
    n = len(lines)
    in_code = False
    fence_char = ''
    fence_len = 0
    while i < n:
        line = lines[i]
        m = FENCE_RE.match(line)
        if m:
            if not in_code:
                in_code = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
            elif set(line.strip()) == {fence_char} and len(line.strip()) >= fence_len:
                in_code = False
            i += 1
            continue
        if not in_code:
            hm = HEADING_RE.match(line)
            if hm:
                events.append((i + 1, len(hm.group(1)), hm.group(2).strip()))
        i += 1
    return events


def _text_segments(lines: List[str], sline: int, eline: int) -> List[Dict[str, Any]]:
    """把纯文本区间按空行切成段落片段。"""
    segs: List[Dict[str, Any]] = []
    buf: List[str] = []
    buf_start = None
    for ln in range(sline, eline + 1):
        line = lines[ln - 1]
        if line.strip() == '':
            if buf:
                segs.append({'start': buf_start, 'end': ln - 1, 'text': '\n'.join(buf)})
                buf, buf_start = [], None
        else:
            if buf_start is None:
                buf_start = ln
            buf.append(line)
    if buf:
        segs.append({'start': buf_start, 'end': eline, 'text': '\n'.join(buf)})
    return segs


def _build_segments(
    lines: List[str], sline: int, eline: int,
    code_blocks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """在 [sline, eline] 内按“代码块原子 + 文本段落”切段（代码块正文不切分）。"""
    cb = sorted([c for c in code_blocks if c['start'] >= sline and c['end'] <= eline],
                key=lambda c: c['start'])
    segs: List[Dict[str, Any]] = []
    cur = sline
    for c in cb:
        if c['start'] > cur:
            segs += _text_segments(lines, cur, c['start'] - 1)
        segs.append({
            'start': c['start'], 'end': c['end'],
            'text': '\n'.join(lines[c['start'] - 1:c['end']]),
        })
        cur = c['end'] + 1
    if cur <= eline:
        segs += _text_segments(lines, cur, eline)
    return segs


def _pack_segments(segs: List[Dict[str, Any]], max_chars: int, overlap: int) -> List[Dict[str, Any]]:
    """把片段按字符预算打包成 chunk，相邻 chunk 之间带 overlap 字符重叠。"""
    chunks: List[Dict[str, Any]] = []
    cur: List[Dict[str, Any]] = []

    def cur_len():
        return sum(len(s['text']) for s in cur)

    for seg in segs:
        if cur and cur_len() + len(seg['text']) + 1 > max_chars:
            chunks.append({
                'line_start': cur[0]['start'],
                'line_end': cur[-1]['end'],
                'text': '\n'.join(s['text'] for s in cur),
            })
            tail: List[Dict[str, Any]] = []
            tlen = 0
            for s in reversed(cur):
                if len(s['text']) > overlap or tlen + len(s['text']) > overlap:
                    break
                tail.insert(0, s)
                tlen += len(s['text']) + 1
            cur = tail
        cur.append(seg)
    if cur:
        chunks.append({
            'line_start': cur[0]['start'],
            'line_end': cur[-1]['end'],
            'text': '\n'.join(s['text'] for s in cur),
        })
    return chunks


def _build_sections(
    lines: List[str], events: List[Any],
    code_blocks: List[Dict[str, Any]],
    max_chars: int, overlap: int,
) -> List[Dict[str, Any]]:
    """按标题层级分块；超长 section 二次切分（代码块不切分），保留 heading_path 与行号。"""
    n = len(lines)
    starts: List[Any] = []
    if not events:
        starts.append((1, []))
    else:
        if events[0][0] > 1:
            starts.append((1, []))
        stack: List[Any] = []
        for (ln, level, title) in events:
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, title))
            starts.append((ln, [t for _, t in stack]))
    chunks: List[Dict[str, Any]] = []
    for idx, (sline, hp) in enumerate(starts):
        eline = starts[idx + 1][0] - 1 if idx + 1 < len(starts) else n
        if sline > eline:
            continue
        seg_text = '\n'.join(lines[sline - 1:eline])
        if len(seg_text) <= max_chars:
            chunks.append({
                'heading_path': hp, 'line_start': sline,
                'line_end': eline, 'text': seg_text,
            })
        else:
            segs = _build_segments(lines, sline, eline, code_blocks)
            for pc in _pack_segments(segs, max_chars, overlap):
                pc['heading_path'] = hp
                chunks.append(pc)
    return chunks


def chunk_markdown(
    text: str, max_chars: int, overlap: int,
    code_blocks: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """把 Markdown 文本切成 chunk 列表。每个 chunk 含 heading_path/line_start/line_end/text。"""
    lines = text.split('\n')
    if code_blocks is None:
        code_blocks = find_code_blocks(lines)
    events = find_headings(lines)
    return _build_sections(lines, events, code_blocks, max_chars, overlap)


def extract_code_blocks(text: str) -> List[Dict[str, Any]]:
    """确定性提取文档内所有 fenced 代码块（供 KbCodeBlock 使用）。"""
    return find_code_blocks(text.split('\n'))


# ─────────────────────────────────────────────────────────────
# 编排器
# ─────────────────────────────────────────────────────────────

class ExtKbOrchestrator:
    """编排文件发现、分块、LLM 抽取、条目聚合、代码块回填与原子写 JSON。"""

    def __init__(self, args):
        self.args = args
        self.agent = ExtKbAgent(args)
        self.model = args.oai_model
        self.pool = ThreadPoolExecutor(max_workers=max(1, args.max_workers))

    # ── 文件发现与输出路径 ─────────────────────────────────

    def discover_files(self) -> List[Dict[str, str]]:
        """发现 MD 文件，返回 [{md, out, doc_id}]；去重、跳过隐藏目录与符号链接循环。"""
        found: List[Dict[str, str]] = []
        seen: set = set()
        for p in self.args.paths:
            if os.path.isfile(p):
                if os.path.splitext(p)[1].lower() != '.md':
                    continue
                md = os.path.abspath(p)
                if os.path.realpath(md) in seen:
                    continue
                seen.add(os.path.realpath(md))
                found.append(self._pair(md, os.path.relpath(md, os.path.dirname(md))))
            elif os.path.isdir(p):
                root = os.path.abspath(p)
                for md in self._walk_md(root):
                    real = os.path.realpath(md)
                    if real in seen:
                        continue
                    seen.add(real)
                    found.append(self._pair(md, os.path.relpath(md, root)))
            else:
                raise FileNotFoundError(f'路径不存在：{p}')
        return found

    def _walk_md(self, root: str) -> List[str]:
        md_files: List[str] = []
        if self.args.no_recursive:
            for f in sorted(os.listdir(root)):
                fp = os.path.join(root, f)
                if os.path.isfile(fp) and os.path.splitext(f)[1].lower() == '.md':
                    md_files.append(fp)
            return md_files
        for rt, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if not d.startswith('.')]
            for f in sorted(fns):
                if os.path.splitext(f)[1].lower() != '.md':
                    continue
                fp = os.path.join(rt, f)
                if os.path.islink(fp):
                    continue  # 跳过符号链接，避免循环
                md_files.append(fp)
        return md_files

    def _pair(self, md: str, rel: str) -> Dict[str, str]:
        doc_id = self._doc_id_from_rel(rel)
        return {'md': md, 'out': self._out_path(md, doc_id), 'doc_id': doc_id}

    @staticmethod
    def _doc_id_from_rel(rel: str) -> str:
        rel = rel.replace('\\', '/')
        if rel.endswith('.md'):
            rel = rel[:-3]
        return rel

    def _out_path(self, md: str, doc_id: str) -> str:
        base = doc_id + '.kb.json'
        if self.args.out_dir:
            out = os.path.normpath(os.path.join(os.path.abspath(self.args.out_dir), base))
            outdir = os.path.abspath(self.args.out_dir)
            if not (out == outdir or out.startswith(outdir + os.sep)):
                raise ValueError(f'输出路径越界 out_dir：{out}')
            return out
        return os.path.join(os.path.dirname(md), os.path.basename(base))

    # ── 增量缓存 ─────────────────────────────────────────

    @staticmethod
    def _should_skip(out_path: str, content_hash: str, force: bool) -> bool:
        if force or not os.path.isfile(out_path):
            return False
        try:
            data = json.load(open(out_path, encoding='utf8', errors='ignore'))
        except Exception:
            return False
        src = data.get('source', {})
        ext = data.get('extractor', {})
        return (
            src.get('content_hash') == content_hash
            and ext.get('prompt_version') == EXT_KB_PROMPT_VERSION
            and data.get('schema_version') == SCHEMA_VERSION
        )

    # ── 单文件处理 ───────────────────────────────────────

    def process_file(self, md: str, out: str, doc_id: str) -> KbDocument:
        args = self.args
        text = read_text(md) or ''
        lines = text.split('\n')
        size = os.path.getsize(md)
        mtime = os.path.getmtime(md)
        content_hash = sha256_hex(text)

        # 确定性代码块（原文轨）
        code_blocks = find_code_blocks(lines)
        chunks = _build_sections(
            lines, find_headings(lines), code_blocks,
            args.max_chars, args.overlap,
        )
        title = self._doc_title(lines, doc_id)

        for ch in chunks:
            ch['chunk_id'] = f"{doc_id}:{ch['line_start']}-{ch['line_end']}"
            ch['text_hash'] = sha256_hex(ch['text'])

        code_objs: List[KbCodeBlock] = []
        for i, cb in enumerate(code_blocks):
            code_objs.append(KbCodeBlock(
                code_id=f"{doc_id}:code:{i + 1}",
                chunk_id='',
                entry_id=None,
                language=cb['language'],
                line_start=cb['start'],
                line_end=cb['end'],
                content_hash=cb['content_hash'],
                content=None if args.no_code_content else cb['content'],
            ))
        for ch in chunks:
            ch['code_block_ids'] = [
                c.code_id for c in code_objs
                if ch['line_start'] <= c.line_start and c.line_end <= ch['line_end']
            ]
            for c in code_objs:
                if ch['line_start'] <= c.line_start and c.line_end <= ch['line_end']:
                    c.chunk_id = ch['chunk_id']

        # 逐 chunk LLM 抽取
        warnings: List[KbWarning] = []
        entry_ref_map: Dict[str, str] = {}
        chunk_results: List[Dict[str, Any]] = []
        for ch in chunks:
            chunk_id = ch['chunk_id']
            try:
                ext = self.agent.extract_chunk(
                    source_uri=md,
                    trust_level=args.trust_level,
                    heading_path=ch['heading_path'],
                    line_start=ch['line_start'],
                    line_end=ch['line_end'],
                    chunk_text=ch['text'],
                )
            except KeyboardInterrupt:
                raise
            except Exception as ex:
                if args.fail_fast:
                    raise RuntimeError(f'chunk {chunk_id} 抽取失败且 --fail-fast：{ex}') from ex
                logger.warning('chunk 抽取失败 %s：%s', chunk_id, ex)
                warnings.append(KbWarning(chunk_id=chunk_id,
                                         code='llm_parse_failed', message=str(ex)))
                chunk_results.append({'ch': ch, 'ext': None})
                continue
            self._backfill_code_blocks(ext, code_objs, ch, warnings, entry_ref_map)
            chunk_results.append({'ch': ch, 'ext': ext})

        # 条目草案 → 合并 → entry_id
        drafts = [
            {'draft': d, 'chunk_id': cr['ch']['chunk_id'], 'text_hash': cr['ch']['text_hash']}
            for cr in chunk_results if cr['ext'] for d in cr['ext'].entries
        ]
        entries = self._merge_entries(drafts)
        name_to_entry = self._name_to_entry(entries)

        # 代码块 entry_id 回填（LLM entry_ref 解析）+ 条目 code_block_ids 解析
        for c in code_objs:
            ref = entry_ref_map.get(c.code_id)
            if ref:
                c.entry_id = name_to_entry.get(ref)
        self._resolve_entry_code_ids(entries, code_objs, drafts)

        # 关系：LLM + 跨条目 alias → 校验 + 去重 + relation_id
        relations = self._build_relations(chunk_results, entries, name_to_entry, warnings, doc_id)

        # 派生代码（默认关闭）
        derived = self._gen_derived_code(code_objs, warnings)

        # chunk 组装（v2：entry_ids / relation_ids / entities 引用）
        kb_chunks: List[KbChunk] = []
        for cr in chunk_results:
            ch, ext = cr['ch'], cr['ext']
            chunk_id = ch['chunk_id']
            if ext is None:
                kb_chunks.append(self._failed_chunk(ch))
                continue
            my_entries = [e for e in entries if chunk_id in e.chunk_ids]
            kb_chunks.append(KbChunk(
                chunk_id=chunk_id,
                heading_path=ch['heading_path'],
                line_start=ch['line_start'],
                line_end=ch['line_end'],
                text_hash=ch['text_hash'],
                summary=ext.summary,
                entry_ids=[e.entry_id for e in my_entries],
                code_block_ids=ch['code_block_ids'],
                relation_ids=[r.relation_id for r in relations if r.chunk_id == chunk_id],
                entities=self._entries_to_entities(my_entries),
                confidence=self._clamp(ext.confidence),
                missing_fields=ext.missing_fields,
                sensitivity=ext.sensitivity if ext.sensitivity in VALID_SENS else 'internal',
                extraction_status='partial' if ext.missing_fields else 'ok',
                evidence_quote=ext.evidence_quote,
                error=None,
            ))

        stats = self._build_stats(kb_chunks, entries, code_objs, relations, derived, warnings)

        doc = KbDocument(
            schema_version=SCHEMA_VERSION,
            doc_id=doc_id,
            source=KbSource(
                path=md, content_hash=content_hash, size=size, mtime=mtime,
                trust_level=args.trust_level,
            ),
            extractor=KbExtractor(
                version=__version__, model=self.model,
                prompt_version=EXT_KB_PROMPT_VERSION,
                generated_at=datetime.now(timezone.utc).isoformat(),
            ),
            title=title,
            summary=self._doc_summary(kb_chunks),
            entries=entries,
            chunks=kb_chunks,
            code_blocks=code_objs,
            derived_code=derived,
            relations=relations,
            warnings=warnings,
            stats=stats,
        )
        doc.model_validate(doc.model_dump())  # 自检
        return doc

    # ── 条目合并 / entry_id ──────────────────────────────

    @staticmethod
    def _entry_merge_key(draft: KbEntryDraft):
        if draft.cve:
            return ('cve', draft.cve[0].strip().upper())
        canon = to_kebab(draft.canonical_name)
        surf = to_kebab(draft.attack_surface[0]) if draft.attack_surface else ''
        return ('name', canon + '|' + surf)

    def _merge_entries(self, drafts: List[Dict[str, Any]]) -> List[KbEntry]:
        groups: Dict[Any, List[Dict[str, Any]]] = {}
        order: List[Any] = []
        for d in drafts:
            key = self._entry_merge_key(d['draft'])
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(d)
        entries: List[KbEntry] = []
        used_ids: set = set()
        for key in order:
            group = groups[key]
            entry = self._merge_drafts(group)
            entry.entry_id = self._assign_entry_id(entry, group[0]['text_hash'], used_ids)
            used_ids.add(entry.entry_id)
            entries.append(entry)
        return entries

    @staticmethod
    def _merge_drafts(group: List[Dict[str, Any]]) -> KbEntry:
        def u(field):
            out: List[str] = []
            for g in group:
                for v in getattr(g['draft'], field):
                    if v and v not in out:
                        out.append(v)
            return out

        canonical = next((g['draft'].canonical_name for g in group if g['draft'].canonical_name), '')
        entry_type = next((g['draft'].entry_type for g in group
                          if g['draft'].entry_type and g['draft'].entry_type != 'unknown'), 'unknown')
        cve, cwe, atk = u('cve'), u('cwe'), u('attack_technique')
        products, versions, surface = u('affected_products'), u('version_range'), u('attack_surface')
        plat, prereq, effects = u('platform'), u('prerequisites'), u('effects')
        fps, apis, refs, aliases = u('fingerprints'), u('function_or_api'), u('references'), u('aliases')
        confidence = max([g['draft'].confidence for g in group] or [0.0])
        chunk_ids: List[str] = []
        for g in group:
            if g['chunk_id'] not in chunk_ids:
                chunk_ids.append(g['chunk_id'])

        has_anchor = bool(cve or canonical or products or surface or fps or apis)
        if not has_anchor:
            entry_type = 'unknown'

        missing: List[str] = []
        if not cve: missing.append('cve')
        if not canonical: missing.append('canonical_name')
        if not products: missing.append('affected_products')
        if not surface: missing.append('attack_surface')
        if not versions: missing.append('version_range')
        if not effects: missing.append('effects')
        if not fps: missing.append('fingerprints')
        if not apis: missing.append('function_or_api')
        for g in group:
            for mf in g['draft'].missing_fields:
                if mf and mf not in missing:
                    missing.append(mf)

        return KbEntry(
            entry_id='', canonical_name=canonical, aliases=aliases,
            cve=cve, cwe=cwe, attack_technique=atk, entry_type=entry_type,
            affected_products=products, version_range=versions,
            attack_surface=surface, platform=plat, prerequisites=prereq,
            effects=effects, fingerprints=fps, function_or_api=apis,
            references=refs, code_block_ids=[], chunk_ids=chunk_ids,
            confidence=confidence, missing_fields=missing,
            extraction_status='partial' if missing else 'ok',
        )

    @staticmethod
    def _assign_entry_id(entry: KbEntry, first_text_hash: str, used: set) -> str:
        if entry.cve:
            base = 'cve:' + entry.cve[0]
        elif entry.canonical_name:
            parts = [entry.canonical_name]
            parts += sorted(entry.affected_products[:2])
            parts += sorted(entry.attack_surface[:2])
            base = to_kebab('|'.join(parts)) or 'entry'
        else:
            base = 'entry:' + first_text_hash[:8]
        cand = base
        n = 1
        while cand in used:
            n += 1
            cand = f"{base}:{first_text_hash[:6]}" + (f'_{n}' if n > 1 else '')
        return cand

    @staticmethod
    def _name_to_entry(entries: List[KbEntry]) -> Dict[str, str]:
        m: Dict[str, str] = {}
        for e in entries:
            m[e.entry_id] = e.entry_id
            for nm in ([e.canonical_name] + e.aliases):
                if nm:
                    m[nm] = e.entry_id
            for cve in e.cve:
                m[cve] = e.entry_id
        return m

    # ── 代码块三轨回填 / 条目-代码块关联 ──────────────────

    def _backfill_code_blocks(
        self, ext: KbChunkExtraction, code_objs: List[KbCodeBlock],
        ch: Dict[str, Any], warnings: List[KbWarning], entry_ref_map: Dict[str, str],
    ):
        in_chunk = [c for c in code_objs if c.chunk_id == ch['chunk_id']]
        for e in ext.code_blocks:
            es, ee = e.line_start, e.line_end
            exact = [c for c in in_chunk if c.line_start <= es and ee <= c.line_end]
            overlap = [c for c in in_chunk if c.line_start <= ee and es <= c.line_end]
            chosen = exact or overlap
            if not chosen:
                warnings.append(KbWarning(
                    chunk_id=ch['chunk_id'], code='code_block_range_mismatch',
                    message=f'代码块行号 {es}-{ee} 未匹配到确定性代码块'))
                continue
            c = chosen[0]
            # 语义轨
            c.purpose = e.purpose or c.purpose
            c.semantic_summary = e.semantic_summary or c.semantic_summary
            if e.actions: c.actions = e.actions
            if e.targets: c.targets = e.targets
            if e.os_platform: c.os_platform = e.os_platform
            if e.runtime_deps: c.runtime_deps = e.runtime_deps
            c.entrypoint = e.entrypoint or c.entrypoint
            if e.dependencies: c.dependencies = e.dependencies
            # 可移植性轨
            if e.executable_as_is is not None:
                c.executable_as_is = e.executable_as_is
            if e.portability in VALID_PORTABILITY:
                c.portability = e.portability
            if e.portability_notes: c.portability_notes = e.portability_notes
            if e.translation_candidates: c.translation_candidates = e.translation_candidates
            if e.sensitivity in VALID_SENS:
                c.sensitivity = e.sensitivity
            # entry_ref（条目解析后回填 entry_id）
            if e.entry_ref:
                entry_ref_map[c.code_id] = e.entry_ref

    def _resolve_entry_code_ids(
        self, entries: List[KbEntry], code_objs: List[KbCodeBlock],
        drafts: List[Dict[str, Any]],
    ):
        for e in entries:
            ids: List[str] = []
            for d in drafts:
                if d['chunk_id'] not in e.chunk_ids:
                    continue
                for ref in d['draft'].code_block_refs:
                    cid = self._match_code_id(code_objs, ref.line_start, ref.line_end, d['chunk_id'])
                    if cid and cid not in ids:
                        ids.append(cid)
            e.code_block_ids = ids

    @staticmethod
    def _match_code_id(code_objs: List[KbCodeBlock], s: int, ee: int, chunk_id: str):
        cands = [c for c in code_objs if c.chunk_id == chunk_id]
        exact = [c for c in cands if c.line_start <= s and ee <= c.line_end]
        ov = [c for c in cands if c.line_start <= ee and s <= c.line_end]
        chosen = exact or ov
        return chosen[0].code_id if chosen else None

    # ── 关系：校验 + alias + relation_id ─────────────────

    @staticmethod
    def _known_ids(entries: List[KbEntry]) -> set:
        known: set = set()
        for e in entries:
            known.add(e.entry_id)
            known.update(e.cve)
            known.update(e.aliases)
            if e.canonical_name:
                known.add(e.canonical_name)
            known.update(e.affected_products)
            known.update(e.attack_surface)
            known.update(e.fingerprints)
            known.update(e.function_or_api)
            known.update(e.cwe)
            known.update(e.attack_technique)
        return known

    @staticmethod
    def _resolve_endpoint(ep_type: str, id_val: str,
                         name_to_entry: Dict[str, str], known: set):
        if not id_val:
            return None
        if ep_type == 'entry':
            # entry 端点统一回填为 entry_id
            return name_to_entry.get(id_val, id_val if id_val in known else None)
        if id_val in known:
            return id_val
        return name_to_entry.get(id_val)  # 可能是条目名，尝试解析

    def _alias_relations(self, entries: List[KbEntry]) -> List[KbRelation]:
        rels: List[KbRelation] = []
        cands = [e for e in entries if e.canonical_name][:50]
        for i in range(len(cands)):
            for j in range(i + 1, len(cands)):
                a, b = cands[i], cands[j]
                na, nb = to_kebab(a.canonical_name), to_kebab(b.canonical_name)
                if not na or not nb:
                    continue
                sub = na in nb or nb in na
                sim = ngram_jaccard(a.canonical_name.lower(), b.canonical_name.lower(), n=3)
                if not (sub or sim >= 0.5):
                    continue
                rtype = 'ALIAS_OF' if sub else 'POSSIBLY_SAME'
                src, tgt = (a, b) if len(na) <= len(nb) else (b, a)
                rels.append(KbRelation(
                    relation_id='', source_type='entry', source_id=src.entry_id,
                    type=rtype, target_type='entry', target_id=tgt.entry_id,
                    chunk_id='', confidence=self._clamp(max(sim, 0.6)),
                ))
        return rels

    def _build_relations(
        self, chunk_results: List[Dict[str, Any]], entries: List[KbEntry],
        name_to_entry: Dict[str, str], warnings: List[KbWarning], doc_id: str,
    ) -> List[KbRelation]:
        known = self._known_ids(entries)
        rels: List[KbRelation] = []
        for cr in chunk_results:
            ext = cr['ext']
            if not ext:
                continue
            for r in ext.relations:
                r.chunk_id = cr['ch']['chunk_id']
                r.confidence = self._clamp(r.confidence)
                rels.append(r)
        rels += self._alias_relations(entries)

        out: List[KbRelation] = []
        seen: set = set()
        for r in rels:
            src = self._resolve_endpoint(r.source_type, r.source_id, name_to_entry, known)
            tgt = self._resolve_endpoint(r.target_type, r.target_id, name_to_entry, known)
            if src is None or tgt is None:
                logger.warning('relation_entity_missing: %s:%s -> %s:%s',
                               r.source_type, r.source_id, r.target_type, r.target_id)
                warnings.append(KbWarning(
                    chunk_id=r.chunk_id or None, code='relation_entity_missing',
                    message=f'{r.source_type}:{r.source_id} -> {r.target_type}:{r.target_id} 端点缺失'))
                continue
            if r.source_type == 'entry' and src != r.source_id:
                r.source_id = src
            if r.target_type == 'entry' and tgt != r.target_id:
                r.target_id = tgt
            key = (r.source_type, r.source_id, r.type, r.target_type, r.target_id, r.chunk_id)
            if key in seen:
                continue
            seen.add(key)
            out.append(r)
        for i, r in enumerate(out):
            r.relation_id = f"{doc_id}:rel:{i + 1}"
        return out

    # ── 派生代码 ─────────────────────────────────────────

    def _gen_derived_code(self, code_objs: List[KbCodeBlock], warnings: List[KbWarning]) -> List[KbDerivedCode]:
        args = self.args
        if not getattr(args, 'gen_translations', False):
            return []
        targets = [t.strip() for t in (getattr(args, 'translation_targets', '') or '').split(',') if t.strip()]
        if not targets:
            return []
        budget = getattr(args, 'max_translations_per_file', 20)
        derived: List[KbDerivedCode] = []
        for cb in code_objs:
            if budget <= 0:
                break
            if cb.portability == 'native' or not cb.translation_candidates:
                continue
            cands = cb.translation_candidates
            for tgt in targets:
                if budget <= 0:
                    break
                if cands and tgt not in cands:
                    continue
                try:
                    res = self.agent.translate_code_block(
                        cb.language, cb.semantic_summary,
                        cb.actions, cb.targets, tgt, cb.content or '',
                    )
                    derived.append(KbDerivedCode(
                        derived_id=f"derived:{cb.code_id}:{tgt}",
                        source_code_id=cb.code_id,
                        entry_id=cb.entry_id,
                        target_language=tgt,
                        content=res['content'],
                        content_hash=sha256_hex(res['content']),
                        semantics_preserved=res['semantics_preserved'],
                        semantics_dropped=res['semantics_dropped'],
                        risk_notes=res['risk_notes'],
                        confidence=self._clamp(res['confidence']),
                        review_status='unreviewed',
                        generated_by=self.model,
                    ))
                    budget -= 1
                except KeyboardInterrupt:
                    raise
                except Exception as ex:
                    logger.warning('派生代码失败 %s -> %s：%s', cb.code_id, tgt, ex)
                    warnings.append(KbWarning(
                        code='derivation_failed',
                        message=f'{cb.code_id} -> {tgt}: {ex}'))
                    budget -= 1
        return derived

    # ── chunk 组装 / 实体 / 统计 / 摘要 ─────────────────

    def _failed_chunk(self, ch: Dict[str, Any]) -> KbChunk:
        return KbChunk(
            chunk_id=ch['chunk_id'],
            heading_path=ch['heading_path'],
            line_start=ch['line_start'],
            line_end=ch['line_end'],
            text_hash=ch['text_hash'],
            summary='',
            entry_ids=[],
            code_block_ids=ch.get('code_block_ids', []),
            relation_ids=[],
            entities=KbEntities(),
            confidence=0.0,
            missing_fields=[],
            sensitivity='internal',
            extraction_status='failed',
            evidence_quote='',
            error='llm_parse_failed',
        )

    @staticmethod
    def _entries_to_entities(entries: List[KbEntry]) -> KbEntities:
        e = KbEntities()

        def add(dst: List[str], vals: List[str]):
            for v in vals:
                if v and v not in dst:
                    dst.append(v)

        for en in entries:
            add(e.cve, en.cve)
            add(e.cwe, en.cwe)
            add(e.attack_technique, en.attack_technique)
            add(e.product, en.affected_products)
            add(e.version_range, en.version_range)
            add(e.attack_surface, en.attack_surface)
            add(e.platform, en.platform)
            add(e.effect, en.effects)
            add(e.fingerprint, en.fingerprints)
            add(e.function_or_api, en.function_or_api)
            add(e.alias, en.aliases)
        return e

    def _build_stats(
        self, kb_chunks: List[KbChunk], entries: List[KbEntry],
        code_objs: List[KbCodeBlock], relations: List[KbRelation],
        derived: List[KbDerivedCode], warnings: List[KbWarning],
    ) -> KbStats:
        by_lang: Dict[str, int] = {}
        for c in code_objs:
            key = (c.language or 'unknown').lower()
            by_lang[key] = by_lang.get(key, 0) + 1
        return KbStats(
            chunks=len(kb_chunks),
            entries=len(entries),
            entries_without_cve=sum(1 for e in entries if not e.cve),
            code_blocks=len(code_objs),
            code_blocks_by_language=by_lang,
            code_blocks_legacy=sum(1 for c in code_objs if (c.language or '').lower() in LEGACY_LANGS),
            derived_code_count=len(derived),
            relations=len(relations),
            alias_relations=sum(1 for r in relations if r.type in ('ALIAS_OF', 'POSSIBLY_SAME')),
            failed_chunks=sum(1 for c in kb_chunks if c.extraction_status == 'failed'),
            warnings=len(warnings),
        )

    @staticmethod
    def _doc_summary(chunks: List[KbChunk], limit: int = 3) -> str:
        seen = set()
        out: List[str] = []
        for ch in chunks:
            if ch.extraction_status == 'failed' or not ch.summary:
                continue
            if ch.summary in seen:
                continue
            seen.add(ch.summary)
            out.append(ch.summary)
            if len(out) >= limit:
                break
        return ' '.join(out)

    @staticmethod
    def _clamp(x: Any) -> float:
        try:
            return max(0.0, min(1.0, float(x)))
        except Exception:
            return 0.0

    @staticmethod
    def _doc_title(lines: List[str], doc_id: str) -> str:
        for (_ln, level, title) in find_headings(lines):
            if level == 1:
                return title
        stem = doc_id.replace('\\', '/').split('/')[-1]
        return stem or doc_id

    # ── 失败隔离的单文件处理 ─────────────────────────────

    def process_file_safe(self, md: str, out: str, doc_id: str) -> Dict[str, Any]:
        text = read_text(md)
        content_hash = sha256_hex(text or '')
        if self._should_skip(out, content_hash, self.args.force):
            logger.info('skip（缓存命中）：%s', md)
            return {'md': md, 'out': out, 'ok': True, 'skipped': True,
                    'chunks': 0, 'warnings': 0}
        try:
            doc = self.process_file(md, out, doc_id)
        except KeyboardInterrupt:
            raise
        except Exception as ex:
            logger.error('处理失败 %s：%s', md, ex)
            if self.args.debug:
                logger.debug(traceback.format_exc())
            return {'md': md, 'out': out, 'ok': False, 'skipped': False,
                    'error': str(ex)}

        if self.args.strict and doc.stats.failed_chunks > 0:
            logger.error('strict：%s 有 %d 个 chunk 失败', md, doc.stats.failed_chunks)
            return {'md': md, 'out': out, 'ok': False, 'skipped': False,
                    'chunks': doc.stats.chunks,
                    'failed': doc.stats.failed_chunks,
                    'error': f'{doc.stats.failed_chunks} 个 chunk 失败（strict）'}

        self._atomic_write(out, doc)
        logger.info(
            '%s -> %s（chunks=%d, entries=%d, code_blocks=%d, failed=%d, warnings=%d）',
            md, out, doc.stats.chunks, doc.stats.entries, doc.stats.code_blocks,
            doc.stats.failed_chunks, doc.stats.warnings,
        )
        return {'md': md, 'out': out, 'ok': True, 'skipped': False,
                'chunks': doc.stats.chunks,
                'entries': doc.stats.entries,
                'failed': doc.stats.failed_chunks,
                'warnings': doc.stats.warnings}

    @staticmethod
    def _atomic_write(out: str, doc: KbDocument):
        d = os.path.dirname(out)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = out + '.tmp'
        with open(tmp, 'w', encoding='utf8') as f:
            f.write(doc.model_dump_json(indent=2))
        os.replace(tmp, out)

    # ── 主流程 ───────────────────────────────────────────

    def run(self) -> int:
        args = self.args
        try:
            pairs = self.discover_files()
        except (FileNotFoundError, ValueError) as ex:
            logger.error(str(ex))
            raise SystemExit(2)

        if not pairs:
            logger.warning('未发现任何 Markdown 文件')
            return 0

        if args.dry_run:
            for pr in pairs:
                print(f'{pr["md"]} -> {pr["out"]}')
            logger.info('dry-run：共 %d 个文件，未调用 LLM', len(pairs))
            return 0

        results: List[Dict[str, Any]] = []
        with self.pool:
            hdls = {
                self.pool.submit(self.process_file_safe, pr['md'], pr['out'], pr['doc_id']): pr
                for pr in pairs
            }
            for h in tqdm(as_completed(hdls), total=len(hdls)):
                results.append(h.result())

        failed = [r for r in results if not r['ok']]
        skipped = sum(1 for r in results if r.get('skipped'))
        done = len(results) - len(failed) - skipped
        logger.info(
            '完成：成功 %d，跳过 %d，失败 %d（共 %d）',
            done, skipped, len(failed), len(results),
        )
        for r in failed:
            logger.error('失败 %s：%s', r['md'], r.get('error'))

        if failed and args.strict:
            raise SystemExit(1)
        return 0


# ─────────────────────────────────────────────────────────────
# 入口与子命令注册
# ─────────────────────────────────────────────────────────────

def ext_kb_handle(args):
    """ext-kb 入口函数。"""
    if getattr(args, 'debug', False):
        logger.setLevel(logging.DEBUG)
        oai_logger.setLevel(logging.DEBUG)
    return ExtKbOrchestrator(args).run()


def reg_subparser(subparsers):
    p = subparsers.add_parser(
        "ext-kb",
        help="从 Markdown 提取 JSON 知识库",
    )
    p.add_argument('paths', nargs='+', help='MD 文件或包含 MD 的目录')
    p.add_argument('-o', '--out-dir', default=None, help='输出目录；默认与源文件同目录')
    p.add_argument('--no-recursive', action='store_true', help='目录只扫描一层')
    p.add_argument('--force', action='store_true', help='忽略缓存，强制重跑')
    p.add_argument('--dry-run', action='store_true', help='只列出文件与输出路径，不调用 LLM')
    p.add_argument('--strict', action='store_true', help='任一文件失败则返回非零并中止')
    p.add_argument('--max-chars', type=int, default=6000, help='单 chunk 最大字符数')
    p.add_argument('--overlap', type=int, default=200, help='二次切分重叠字符数')
    p.add_argument('--max-workers', type=int, default=4, help='文件级并发数')
    p.add_argument('--trust-level', default='internal', help='写入 source.trust_level')
    p.add_argument('--no-code-content', action='store_true',
                   help='代码块只存 hash/行号，不存正文')
    p.add_argument('--fail-fast', action='store_true',
                   help='单文件内部失败立即中止该文件')
    # v2 新增：派生代码
    p.add_argument('--gen-translations', action='store_true',
                   help='为古早代码块生成现代语言派生代码（默认关闭，产物标记 unreviewed）')
    p.add_argument('--translation-targets', default='powershell,python',
                   help='派生代码目标语言，逗号分隔')
    p.add_argument('--max-translations-per-file', type=int, default=20,
                   help='单文件派生代码上限，防止成本失控')
    p.set_defaults(func=ext_kb_handle)
    return p
