# -*- coding: utf-8 -*-

"""gba2godot 子命令 Pydantic 模型：ROM→Godot 流水线状态机、门禁与产物。

遵循 AGENTS.md 约定：所有字段带 `Field(..., description=...)`。
LLM 只负责编排/推断/修错；门禁（Gate）由工具返回的结构化结果确定性地判定。
（类定义顺序：被引用的类在前，避免前向引用。）
"""

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


# ── 门禁 ─────────────────────────────────────────


class GateResult(BaseModel):
    """单个阶段门禁的确定性判定结果。"""
    stage: str = Field('', description="阶段名：recon/recompile/verify_native/locate_assets/export_assets/godot_scaffold/integration/finalize")
    passed: bool = Field(False, description="门禁是否通过")
    reason: str = Field('', description="通过/未通过的原因")
    evidence: str = Field('', description="证据：日志片段、diff 路径或结构化结果摘要")
    retried: int = Field(0, description="本阶段已回退修复次数")
    max_retry: int = Field(3, description="本阶段允许的最大回退次数")
    stop: bool = Field(False, description="超过最大回退次数、流水线是否应停止")


# ── 侦察阶段 ─────────────────────────────────────


class RomInfo(BaseModel):
    """ROM 头部解析与侦察结果。"""
    title: str = Field('', description="ROM 标题（头内 ASCII 或文件名推断）")
    game_code: str = Field('', description="Game Code（标准头 0x10B 的 5 字节）")
    region: str = Field('', description="区域：JP/US/EU/FR/DE/IT/.../unknown")
    size: int = Field(0, description="ROM 文件字节数")
    known_game: bool = Field(False, description="是否命中已知热门游戏（可走 hypercutter 直取）")
    symbol_source: Optional[str] = Field(None, description="符号来源：gbarecomp/Ghidra/romdevtools/none")
    is_gba: bool = Field(False, description="是否判定为合法 GBA ROM（大小 + 入口点校验）")
    header_valid: bool = Field(False, description="是否含标准 GBA 头部（0x112==0x96）")
    entry_point: int = Field(0, description="GBA 入口点（RAM 地址，标准头 0x133）")
    source: str = Field('python-header', description="信息获取途径：gbarecomp / python-header / filename")
    note: str = Field('', description="补充说明（如硬引导 ROM、无标准头）")


class FunctionEntry(BaseModel):
    """一个被静态分析识别出的函数。"""
    address: int = Field(0, description="函数起始地址（ROM 内偏移）")
    size: int = Field(0, description="函数估计字节数")
    kind: Literal["arm", "thumb"] = Field('arm', description="指令集模式")
    confidence: float = Field(0.0, description="识别置信度 0.0-1.0")
    name: str = Field('', description="符号名或占位名（如 func_0x000123）")


class SemanticMap(BaseModel):
    """静态分析得到的语义地图。"""
    functions: List[FunctionEntry] = Field(default_factory=list, description="识别出的函数边界")
    jump_tables: List[int] = Field(default_factory=list, description="跳转表候选偏移（ROM 内）")
    screenshots: List[str] = Field(default_factory=list, description="运行时截图/素材区域描述占位（无 mGBA 参考运行时为候选区域标记）")
    asset_regions: List[str] = Field(default_factory=list, description="疑似素材/数据区的偏移区间描述（如 0x10000-0x12000）")
    code_coverage: float = Field(0.0, description="扫描区内判定为代码的比例（用于侦察门禁）")
    scanned_bytes: int = Field(0, description="实际扫描的字节数")
    total_bytes: int = Field(0, description="ROM 总字节数")


# ── 状态 ─────────────────────────────────────────


class Gba2GodotState(BaseModel):
    """ROM→Godot 流水线任务状态机。"""
    rom: str = Field('', description="输入 GBA ROM 路径")
    out_dir: str = Field('./gba2godot_out', description="输出 Godot 项目目录")
    work_dir: str = Field('./gba2godot_out/.work', description="中间产物目录")
    godot_version: str = Field('4.3', description="目标 Godot 主版本（4.3/4.4/4.5）")
    dry_run: bool = Field(False, description="是否仅做侦察与静态分析")
    stage: str = Field('recon', description="当前阶段：recon/recompile/verify_native/locate_assets/export_assets/godot_scaffold/integration/finalize")
    retry_counts: Dict[str, int] = Field(default_factory=dict, description="各阶段回退修复计数（阶段→次数）")
    gates: Dict[str, GateResult] = Field(default_factory=dict, description="各阶段门禁结果（阶段→GateResult）")
    artifacts: Dict[str, str] = Field(default_factory=dict, description="各阶段关键产物路径（阶段→路径）")
    rom_info: Optional[RomInfo] = Field(None, description="侦察得到的 ROM 头信息")
    semantic_map: Optional[SemanticMap] = Field(None, description="静态分析得到的语义地图")
    notes: List[str] = Field(default_factory=list, description="分析笔记")
    next_action: str = Field('', description="下一步动作")


# ── 侦察解读（LLM 输出） ────────────────────────


class ReconHypothesis(BaseModel):
    """LLM 对侦察结果的推断（“这是什么游戏、代码结构怎样、哪些区域疑似素材”）。"""
    what_game: str = Field('', description="对游戏类型/玩法的推断")
    code_structure: str = Field('', description="对代码结构（主循环/系统调用/素材管理）的推断")
    suspected_assets: List[str] = Field(default_factory=list, description="疑似素材区（tiles/palettes/sprites/maps/audio）及理由")
    risks: List[str] = Field(default_factory=list, description="重编译/移植的主要风险")
    confidence: str = Field('medium', description="推断置信度：low/medium/high")


# ── 素材阶段 ─────────────────────────────────────


class AssetHypothesis(BaseModel):
    """一条素材定位假设。"""
    kind: Literal["tile", "palette", "sprite", "map", "audio"] = Field('tile', description="素材类别")
    candidate_offset: int = Field(0, description="候选字节区段在 ROM 内的偏移")
    size: int = Field(0, description="区段估计字节数")
    format_guess: str = Field('', description="格式猜测（如 8x8 1bpp tile、16-bit RGB565 调色板）")
    probe_result: Optional[str] = Field(None, description="解码试探结果摘要（与截图比对结论）")
    verified: bool = Field(False, description="是否经像素比对验证与运行时截图一致")


class AssetExportReport(BaseModel):
    """素材批量导出结果。"""
    exported: Dict[str, List[str]] = Field(default_factory=dict, description="按类别→导出文件路径列表")
    pixel_mismatch_count: int = Field(0, description="抽样像素比对不一致的区段数")
    audio_mismatch_count: int = Field(0, description="音频抽样比对不一致的段数")
    note: str = Field('', description="导出备注")


# ── Godot 合成阶段 ─────────────────────────────────


class GdextensionPlan(BaseModel):
    """GDExtension 封装方案。"""
    library_name: str = Field('', description="共享库名（如 libgba_native.so/.dll）")
    entry_symbol: str = Field('GdGbaNative', description="GDExtension 注册入口符号")
    source_lib_path: str = Field('', description="重编译产物的静态库/共享库路径")
    godot_cpp_branch: str = Field('4.3', description="与目标 Godot 版本匹配的 godot-cpp 分支")
    gdextension_path: str = Field('', description="生成的 .gdextension 文件路径")
    note: str = Field('', description="绑定胶水/符号摘要")


class GextScaffoldDraft(BaseModel):
    """LLM 起草的 GDExtension 文件与绑定胶水代码草案。"""
    gdextension_file: str = Field('', description="完整的 .gdextension 文件内容")
    binding_glue: str = Field('', description="绑定胶水（gdextension 入口 / GDScript 调用封装）代码草案")
    notes: str = Field('', description="符号对应关系与加载注意事项")


class IntegrationTestResult(BaseModel):
    """Godot 集成验证单用例结果。"""
    case_name: str = Field('', description="用例名（如 title_screen、first_level）")
    passed: bool = Field(False, description="是否通过（关键断言 + 无阻塞崩溃）")
    frame_diff: Optional[float] = Field(None, description="与参考的逐帧像素差异（0-1）")
    crash_log: Optional[str] = Field(None, description="崩溃日志摘录（无崩溃为 null）")


# ── 修复/脚手架辅助 ───────────────────────────────


class FixSuggestion(BaseModel):
    """LLM 对编译/链接/像素 diff 失败的最小修复建议。"""
    stage: str = Field('', description="出错的阶段")
    diagnosis: str = Field('', description="根因诊断")
    fix: str = Field('', description="最小修复建议")
    commands: List[str] = Field(default_factory=list, description="建议执行的命令")
    confidence: str = Field('medium', description="建议置信度：low/medium/high")


# ── 最终报告 ─────────────────────────────────────


class Gba2GodotReport(BaseModel):
    """gba2godot 最终交付报告。"""
    status: str = Field('needs_approval', description="done|blocked|needs_approval|dry_run_done")
    stage: str = Field('', description="最终停留阶段")
    rom: str = Field('', description="输入 ROM")
    summary: str = Field('', description="总体结论摘要")
    gates: Dict[str, GateResult] = Field(default_factory=dict, description="各阶段门禁结果")
    artifacts: Dict[str, str] = Field(default_factory=dict, description="关键产物路径")
    blockers: List[str] = Field(default_factory=list, description="未解决的阻塞项/缺少的工具")
    next_action: str = Field('', description="建议的下一步/人工检查项")
