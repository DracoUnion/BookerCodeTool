# -*- coding: utf-8 -*-

"""gba2godot 子命令：GBA ROM → 可运行 Godot 4 项目（编排器 + 开放工具调用循环）。

- 编排器 `Gba2GodotOrchestrator` 的 `run()` 通过 `call_llm_with_toolcall_retry()`
  进入开放工具循环；LLM 负责编排/推断/修错，**门禁由 `tool_check_gate` 确定性判定**。
- 侦察阶段（ROM 头解析 + 静态符号扫描）是确定性的，含纯 Python 兜底：
  `--dry-run` 时只执行侦察 + 静态分析 + 语义地图，不编译/不导出/不进 LLM 循环，
  可在无外部工具链、无 LLM 的情况下完成，并写 `state.json`（recon 门禁）。
"""

import json
import logging
import re
import traceback
from os import path
from typing import Dict, List, Any, Optional, Callable

import json_repair

from .openai import logger as oai_logger
from .util import render_prompt, write_text, json_dump_model
from .gba2godot_models import *
from .gba2godot_pmt import GBA2GODOT_SYSTEM_PROMPT, GBA2GODOT_ROUND_PROMPT
from .gba2godot_tools import Gba2GodotTools, _STAGES


logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(name)s][%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)


def parse_final(ans: str) -> Gba2GodotReport:
    """把最终交付文本解析为 Gba2GodotReport（容错提取 JSON）。"""
    text = ans.strip()
    if text.startswith('```'):
        m = re.search(r'```(?:json)?\s*([\s\S]+?)```', text)
        if m:
            text = m.group(1)
    data = None
    try:
        data = json_repair.loads(text)
    except Exception:
        data = None
    if not isinstance(data, dict):
        try:
            start = text.find('{')
            end = text.rfind('}')
            if start != -1 and end > start:
                data = json_repair.loads(text[start:end + 1])
        except Exception:
            data = None
    if not isinstance(data, dict):
        return Gba2GodotReport(
            status='needs_approval',
            stage='UNKNOWN',
            rom='',
            summary=f'无法解析模型最终输出，原文如下：\n{text[:2000]}',
            blockers=['最终输出非合法 JSON'],
            next_action='人工介入',
        )
    if 'done' in data and 'status' not in data:
        data['status'] = 'done'
    # 清洗嵌套的门禁/产物
    if isinstance(data.get('gates'), dict):
        clean_gates = {}
        for k, v in data['gates'].items():
            if isinstance(v, dict):
                try:
                    clean_gates[k] = GateResult(**v)
                except Exception:
                    clean_gates[k] = GateResult(stage=k, passed=bool(v.get('passed')))
            data['gates'] = clean_gates
    try:
        return Gba2GodotReport(**data)
    except Exception:
        return Gba2GodotReport(
            status='needs_approval',
            stage=str(data.get('stage', 'UNKNOWN')),
            rom=str(data.get('rom', '')),
            summary=str(data.get('summary', json_dump_model(data))),
            blockers=['最终输出字段不全，请人工检查'],
            next_action='人工介入',
        )


class Gba2GodotOrchestrator:
    """gba2godot 编排器：确定性侦察 + 开放工具循环 + 确定性门禁。"""

    def __init__(self, args):
        self.args = args
        self.tools = Gba2GodotTools(args)
        self.llm = self.tools.llm
        self.max_steps = getattr(args, 'max_steps', 80)
        logger.info('可用工具：%s', list(self.tools.get_tool_dict().keys()))
        logger.info('外部工具状态：%s', json_dump_model(self.tools._bin_status()))

    # ── 确定性阶段步骤 ─────────────────────────────────────

    def step_recon(self) -> GateResult:
        """step_recon：ROM 侦察 + 静态分析 + 侦察门禁（纯确定性，含 Python 兜底）。"""
        logger.info('[recon] ROM 侦察与静态分析')
        rom_info = self.tools.tool_rom_info()
        smap = self.tools.tool_analyze()
        gate = self.tools.tool_check_gate('recon')
        self.tools.state.stage = 'recon' if not gate['passed'] else 'recompile'
        self.tools._save_state()
        logger.info('[recon] 门禁：%s | 标题：%s | 代码覆盖率：%.3f | 函数数：%d',
                    '通过' if gate['passed'] else '未通过',
                    rom_info.title, smap.code_coverage, len(smap.functions))
        return self.tools.state.gates['recon']

    def _dry_run_report(self) -> Gba2GodotReport:
        """dry-run：完成侦察 + 静态分析后，产出 recon-only 报告（不进 LLM 循环）。"""
        st = self.tools.state
        missing = [k for k, v in self.tools._bin_status().items() if not v]
        recon = st.gates.get('recon')
        if recon and recon.passed:
            gate_desc = '通过'
        elif recon:
            gate_desc = f'未通过（{recon.reason}）'
        else:
            gate_desc = '未评估'
        summary = (
            f'dry-run 完成：侦察+静态分析。recon 门禁{gate_desc}。'
            '语义地图已输出。'
        )
        report = Gba2GodotReport(
            status='dry_run_done',
            stage='recon',
            rom=st.rom,
            summary=summary,
            gates=st.gates,
            artifacts=st.artifacts,
            blockers=[f'外部工具缺失：{",".join(missing)}'] if missing else [],
            next_action='（dry-run 到此为止；去掉 --dry-run 将进入 LLM 编排的完整流水线）',
        )
        return report

    def _full_report(self) -> Gba2GodotReport:
        """完整流水线：确定性侦察后进入开放工具循环，由 LLM 编排余下阶段。"""
        st = self.tools.state
        user_input = (
            f'ROM：{st.rom}\n'
            f'输出 Godot 项目目录：{st.out_dir}\n'
            f'Godot 版本：{st.godot_version}（godot-cpp 分支需匹配）\n'
            f'像素 diff 阈值：{self.tools.pixel_diff_threshold}，单阶段最大回退：{self.tools.max_retry}\n'
            f'外部工具状态：{json_dump_model(self.tools._bin_status())}\n'
            f'当前阶段：{st.stage}'
        )
        round_prompt = render_prompt(
            GBA2GODOT_ROUND_PROMPT,
            state_json=json_dump_model(st),
            user_input=user_input,
            tool_results_json='无',
        )
        msgs = [
            {'role': 'system', 'content': GBA2GODOT_SYSTEM_PROMPT},
            {'role': 'user', 'content': round_prompt},
        ]
        msgs[1]['content'] += (
            f'\n\n（本次运行步数上限：{self.max_steps} 轮；单阶段回退上限：'
            f'{self.tools.max_retry}。接近上限时优先收敛并调用 tool_finish。）'
        )
        final: Gba2GodotReport = self.llm.call_llm_with_toolcall_retry(
            msgs, self.args.oai_model,
            self.tools.get_tool_defs(),
            self.tools.get_tool_dict(),
            tool_finish_name='tool_finish',
            history_fname=path.join(self.tools.work_dir, 'history.yaml'),
            retry=self.args.retry,
            temp=self.args.temp,
            top_p=self.args.top_p,
            frequency_penalty=self.args.frequency_penalty,
            presence_penalty=self.args.presence_penalty,
            max_tokens=self.args.max_tokens,
            extra_body=self.args.extra_body,
            parse_output=parse_final,
        )
        # 兜底：推理模型可能把最终 JSON 放进 reasoning_content 导致解析失败
        if (getattr(final, 'status', '') == 'needs_approval'
                and getattr(final, 'stage', '') == 'UNKNOWN'):
            try:
                final = self.tools.tool_rebuild_report()
            except Exception as ex:
                logger.warning('重建报告失败：%s', ex)
        # 用循环内更新过的状态回填门禁/产物
        final.gates = self.tools.state.gates or final.gates
        final.artifacts = self.tools.state.artifacts or final.artifacts
        final.stage = self.tools.state.stage or final.stage
        # 若最终 JSON 未解析成功（摘要为解析兜底文案），用真实门禁状态重写摘要/阻塞项
        if '无法解析模型最终输出' in (final.summary or '') or not (final.summary or '').strip():
            final = self._enrich_report(final)
        return final

    def _enrich_report(self, report: Gba2GodotReport) -> Gba2GodotReport:
        """用确定性门禁状态与工具可用性重写报告摘要/阻塞项（模型未给出可用 JSON 时）。"""
        st = self.tools.state
        missing = [k for k, v in self.tools._bin_status().items() if not v]
        gate_desc = []
        for stage in _STAGES:
            g = st.gates.get(stage)
            if not g:
                continue
            gate_desc.append(f'{stage}={"通过" if g.passed else "未通过"}{("（" + g.reason + "）") if (g.reason and not g.passed) else ""}')
        blockers = list(report.blockers)
        if missing:
            blockers.append('外部工具缺失：' + ','.join(missing))
        for stage, g in st.gates.items():
            if not g.passed and not g.reason.startswith('外部工具缺失'):
                blockers.append(f'{stage} 门禁未通过：{g.reason}')
        summary = 'ROM→Godot 流水线（LLM 编排）：' + ('；'.join(gate_desc) or '未评估任何门禁')
        report.summary = summary
        report.blockers = blockers
        report.status = 'blocked' if any(
            (st.gates[s].stop) for s in st.gates if s in _STAGES) else 'needs_approval'
        if not report.next_action:
            report.next_action = '安装外部工具链（gbarecomp/godot/mGBA/gbakit）并补齐门禁后重跑，或人工检查各阶段诊断日志。'
        return report

    def run(self) -> Gba2GodotReport:
        """主流程：确定性侦察 →（dry-run 到此为止；否则开放工具循环）。"""
        self.step_recon()
        if self.tools.dry_run:
            report = self._dry_run_report()
        else:
            # 侦察门禁直接不可继续（ROM 非法且无法回退）时，跳过无意义的 LLM 循环
            recon = self.tools.state.gates.get('recon')
            if recon and not recon.passed and recon.stop:
                report = self._dry_run_report()
                report.status = 'blocked'
                report.summary = f'侦察门禁失败且已超回退上限：{recon.reason}'
            else:
                report = self._full_report()

        report_path = path.join(self.tools.out_dir, 'report.json')
        write_text(report_path, json.dumps(
            report.model_dump(), ensure_ascii=False, indent=2))
        logger.info('流程结束：%s | 阶段：%s', report.status, report.stage)
        logger.info('最终报告已写入：%s', report_path)
        print(json_dump_model(report))
        return report


# ── 处理入口 ─────────────────────────────────


def gba2godot_handle(args):
    """入口函数：创建编排器并运行完整流程。"""
    if getattr(args, 'debug', False):
        logger.setLevel(logging.DEBUG)
        oai_logger.setLevel(logging.DEBUG)
    return Gba2GodotOrchestrator(args).run()


def reg_subparser(subparsers):
    p = subparsers.add_parser(
        'gba2godot',
        help='GBA ROM → 可运行 Godot 4 项目（确定性工具 + LLM 编排 + 确定性门禁）',
    )
    p.add_argument(
        '-R', '--rom', required=True,
        help='输入 GBA ROM 路径',
    )
    p.add_argument(
        '-o', '--out', default='./gba2godot_out',
        help='输出 Godot 项目目录（默认 ./gba2godot_out）',
    )
    p.add_argument(
        '--work-dir', default='',
        help='中间产物目录（侦察/重编译/素材）；缺省为 --out 下的 .work/',
    )
    p.add_argument(
        '--godot-version', default='4.3',
        help='目标 Godot 主版本（4.3 / 4.4 / 4.5），默认 4.3',
    )
    p.add_argument(
        '--gbarecomp-dir', default='',
        help='gbarecomp 工具链根目录；缺省从 PATH / 环境变量 GBA2GODOT_GBARECOMP_DIR 查找',
    )
    p.add_argument(
        '--max-retry', type=int, default=3,
        help='单阶段最大回退修复次数，默认 3',
    )
    p.add_argument(
        '--pixel-diff-threshold', type=float, default=0.02,
        help='行为验证的像素差异阈值，默认 0.02',
    )
    p.add_argument(
        '--dry-run', action='store_true',
        help='只执行侦察和静态分析，不编译/不导出/不进 LLM 循环',
    )
    p.add_argument(
        '-ms', '--max-steps', type=int, default=80,
        help='开放工具循环步数上限（提示模型收敛，默认 80）',
    )
    p.set_defaults(func=gba2godot_handle)
