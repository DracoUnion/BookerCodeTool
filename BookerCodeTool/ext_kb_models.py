# -*- coding: utf-8 -*-
"""ext-kb 子命令的 Pydantic 数据模型（schema 2.0）。

以 `KbEntry`（漏洞/技术条目）为一等实体，CVE 降为可选锚点。
代码块分三轨：原文轨（确定性提取，永不改写）/ 语义轨 / 可移植性轨；
派生代码独立为 `KbDerivedCode`，默认不生成，需 `--gen-translations` 显式开启。
所有字段带 `description`。
"""

from pydantic import BaseModel, Field
from typing import *


# ── 来源 / 抽取器 ─────────────────────────────────────────


class KbSource(BaseModel):
    """来源 Markdown 文件的元数据。"""
    path: str = Field(description='来源 Markdown 文件路径')
    content_hash: str = Field(description='内容 sha256 摘要，形如 sha256:<hex>')
    size: int = Field(description='文件字节数')
    mtime: float = Field(description='文件最后修改时间（Unix 时间戳）')
    trust_level: str = Field(default='internal', description='来源信任级别')


class KbExtractor(BaseModel):
    """生成该知识库的抽取器信息。"""
    name: str = Field(default='ext-kb', description='抽取器名称')
    version: str = Field(description='工具版本')
    model: str = Field(description='使用的 LLM 模型名')
    prompt_version: str = Field(description='提示词模板版本')
    generated_at: str = Field(description='生成时间（ISO8601）')


# ── 条目（一等实体）─────────────────────────────────────


class KbEntry(BaseModel):
    """漏洞/技术条目，CVE 可选，不依赖 CVE 作为唯一身份。"""
    entry_id: str = Field(description='条目确定性 id（cve: / 名称+攻击面 / 标题+代码块 hash）')
    canonical_name: str = Field(default='', description='规范化名称（技术名/标题）')
    aliases: List[str] = Field(default_factory=list, description='别名（含被合并的其余 CVE）')
    cve: List[str] = Field(default_factory=list, description='CVE 列表（可空）')
    cwe: List[str] = Field(default_factory=list, description='CWE 列表')
    attack_technique: List[str] = Field(default_factory=list, description='攻击技术（MITRE ATT&CK 等）')
    entry_type: str = Field(default='unknown',
                            description='vuln|technique|misconfig|exposure|tool_abuse|unknown')
    affected_products: List[str] = Field(default_factory=list, description='受影响产品')
    version_range: List[str] = Field(default_factory=list, description='受影响版本区间')
    attack_surface: List[str] = Field(default_factory=list, description='攻击面：端口/协议/路径/接口/文件/组件')
    platform: List[str] = Field(default_factory=list, description='OS/运行时/架构')
    prerequisites: List[str] = Field(default_factory=list, description='前置条件')
    effects: List[str] = Field(default_factory=list, description='影响：读/写文件/执行命令/提权/信息泄露')
    fingerprints: List[str] = Field(default_factory=list, description='错误信息/响应特征/banner/函数名/payload 特征')
    function_or_api: List[str] = Field(default_factory=list, description='涉及的函数/API')
    references: List[str] = Field(default_factory=list, description='引用')
    code_block_ids: List[str] = Field(default_factory=list, description='关联代码块 code_id')
    chunk_ids: List[str] = Field(default_factory=list, description='来源 chunk 的 chunk_id')
    confidence: float = Field(default=0.0, description='条目置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='原文缺失的字段名（可含 "cve"）')
    extraction_status: str = Field(default='ok', description='ok|partial|failed')


# ── 代码块（三轨）──────────────────────────────────────


class KbCodeBlock(BaseModel):
    """确定性代码块。

    原文轨（language/行号/content_hash/content）由宿主从源文件提取，永不改写；
    语义轨（purpose/semantic_summary/actions/...）与可移植性轨由 LLM 回填。
    硬约束：content 永不改写；translation_candidates 只放语言名，不放翻译后代码。
    """
    code_id: str = Field(description='代码块 id')
    chunk_id: str = Field(default='', description='所属 chunk 的 id')
    entry_id: Optional[str] = Field(default=None, description='关联条目 id')

    # 原文轨（确定性提取，不经过 LLM）
    language: str = Field(default='', description='代码块语言（来自栅栏 info string）')
    line_start: int = Field(description='起始行号（1-based，开栅栏行）')
    line_end: int = Field(description='结束行号（1-based，闭栅栏行）')
    content_hash: str = Field(description='代码正文 sha256 摘要')
    content: Optional[str] = Field(default=None, description='代码正文（--no-code-content 时为 None）')

    # 语义轨（LLM 抽取，跨语言复用）
    purpose: str = Field(default='', description='一句话用途')
    semantic_summary: str = Field(default='', description='现代语言描述其行为的语义摘要')
    actions: List[str] = Field(default_factory=list,
                               description='行为枚举：registry_write|registry_read|file_write|file_read|'
                                           'process_spawn|service_create|scheduled_task|wmi_query|com_object|'
                                           'network_connect|dll_load|env_var|user_account|other')
    targets: List[str] = Field(default_factory=list, description='目标：注册表/文件路径/WMI 类/COM ProgID/URL/进程名/服务名')
    os_platform: List[str] = Field(default_factory=list, description='原文明确提到的系统版本')
    runtime_deps: List[str] = Field(default_factory=list, description='运行时依赖：wscript|cscript|cmd.exe|powershell|python2...')
    entrypoint: Optional[str] = Field(default=None, description='入口函数/方法名')
    dependencies: List[str] = Field(default_factory=list, description='依赖项')

    # 可执行性/可移植性轨
    executable_as_is: Optional[bool] = Field(default=None, description='原文明确说明才填 true/false，否则 null')
    portability: str = Field(default='unknown', description='native|needs_runtime|legacy_only|not_executable|unknown')
    portability_notes: List[str] = Field(default_factory=list, description='可移植性说明（运行时是否现代系统仍默认提供、是否常被 EDR 拦截等）')
    translation_candidates: List[str] = Field(default_factory=list, description='可翻译目标语言名数组（不含代码）')

    sensitivity: str = Field(default='internal', description='public|internal|restricted')


class KbCodeBlockRef(BaseModel):
    """条目对代码块的行号引用（LLM 返回，宿主解析为 code_id）。"""
    line_start: int = Field(description='代码块起始行号（1-based）')
    line_end: int = Field(description='代码块结束行号（1-based）')
    purpose: str = Field(default='', description='代码块用途一句话')


class KbEntryDraft(BaseModel):
    """LLM 返回的条目草案（不含 entry_id / chunk_ids / code_block_ids，由宿主补全）。"""
    canonical_name: str = Field(default='', description='规范化名称')
    aliases: List[str] = Field(default_factory=list, description='别名')
    cve: List[str] = Field(default_factory=list, description='CVE（可空）')
    cwe: List[str] = Field(default_factory=list, description='CWE')
    attack_technique: List[str] = Field(default_factory=list, description='攻击技术')
    entry_type: str = Field(default='unknown', description='条目类型')
    affected_products: List[str] = Field(default_factory=list, description='受影响产品')
    version_range: List[str] = Field(default_factory=list, description='版本区间')
    attack_surface: List[str] = Field(default_factory=list, description='攻击面')
    platform: List[str] = Field(default_factory=list, description='平台')
    prerequisites: List[str] = Field(default_factory=list, description='前置条件')
    effects: List[str] = Field(default_factory=list, description='影响')
    fingerprints: List[str] = Field(default_factory=list, description='指纹')
    function_or_api: List[str] = Field(default_factory=list, description='函数/API')
    references: List[str] = Field(default_factory=list, description='引用')
    code_block_refs: List[KbCodeBlockRef] = Field(default_factory=list, description='代码块行号引用')
    confidence: float = Field(default=0.0, description='置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='缺失字段名（可含 "cve"）')


# ── 派生代码（默认关闭）─────────────────────────────────


class KbDerivedCode(BaseModel):
    """派生（翻译/改写）代码，独立轨道，默认不生成，需 --gen-translations。"""
    derived_id: str = Field(description='派生代码 id')
    source_code_id: str = Field(description='来源代码块 code_id')
    entry_id: Optional[str] = Field(default=None, description='关联条目 id')
    target_language: str = Field(description='目标语言')
    content: str = Field(description='派生后代码正文')
    content_hash: str = Field(description='派生正文 sha256 摘要')
    semantics_preserved: List[str] = Field(default_factory=list, description='保留的核心行为')
    semantics_dropped: List[str] = Field(default_factory=list, description='无法等价实现的行为')
    risk_notes: List[str] = Field(default_factory=list, description='行为差异/依赖变化/可执行性风险')
    confidence: float = Field(default=0.0, description='置信度 0~1')
    review_status: str = Field(default='unreviewed', description='unreviewed|reviewed|rejected')
    generated_by: str = Field(description='生成该派生代码的模型名')


# ── 关系 / 实体 ─────────────────────────────────────────


class KbRelation(BaseModel):
    """实体间关系（有向边），端点类型扩展、支持 entry 为端点。"""
    relation_id: str = Field(default='', description='关系确定性 id（宿主生成）')
    source_type: str = Field(description='entry|cve|cwe|attack_technique|product|tool|actor|surface|fingerprint|runtime|action')
    source_id: str = Field(description='源实体/条目标识')
    type: str = Field(description='AFFECTS|REQUIRES|PRODUCES|MATCHES|USES|ALIAS_OF|POSSIBLY_SAME|HAS_CVE|RELATES_TO|IMPLEMENTS|TARGETS|OBSERVABLE_AS')
    target_type: str = Field(description='目标实体类型')
    target_id: str = Field(description='目标实体/条目标识')
    chunk_id: str = Field(default='', description='所在 chunk id（宿主回填）')
    confidence: float = Field(default=0.0, description='关系置信度 0~1')


class KbEntities(BaseModel):
    """chunk 级多锚点实体集合（作为文档级实体索引的 chunk 贡献）。"""
    cve: List[str] = Field(default_factory=list, description='CVE')
    cwe: List[str] = Field(default_factory=list, description='CWE')
    attack_technique: List[str] = Field(default_factory=list, description='攻击技术')
    product: List[str] = Field(default_factory=list, description='产品')
    version_range: List[str] = Field(default_factory=list, description='版本区间')
    protocol: List[str] = Field(default_factory=list, description='协议')
    port: List[str] = Field(default_factory=list, description='端口')
    tool: List[str] = Field(default_factory=list, description='工具')
    actor: List[str] = Field(default_factory=list, description='角色')
    attack_surface: List[str] = Field(default_factory=list, description='攻击面')
    platform: List[str] = Field(default_factory=list, description='平台')
    effect: List[str] = Field(default_factory=list, description='影响')
    fingerprint: List[str] = Field(default_factory=list, description='指纹')
    function_or_api: List[str] = Field(default_factory=list, description='函数/API')
    alias: List[str] = Field(default_factory=list, description='别名')


class KbWarning(BaseModel):
    """处理过程中的警告。"""
    chunk_id: Optional[str] = Field(default=None, description='相关 chunk id（可空）')
    code: str = Field(description='警告码：llm_parse_failed|code_block_range_mismatch|'
                                   'relation_entity_missing|derivation_failed')
    message: str = Field(description='警告说明')


class KbStats(BaseModel):
    """文档级统计（v2 扩展）。"""
    chunks: int = Field(default=0, description='chunk 总数')
    entries: int = Field(default=0, description='条目总数')
    entries_without_cve: int = Field(default=0, description='无 CVE 的条目数')
    code_blocks: int = Field(default=0, description='代码块总数')
    code_blocks_by_language: Dict[str, int] = Field(default_factory=dict, description='按语言统计的代码块数')
    code_blocks_legacy: int = Field(default=0, description='古早语言（vbs/bat/cmd/ps1 等）代码块数')
    derived_code_count: int = Field(default=0, description='派生代码数')
    relations: int = Field(default=0, description='合法关系总数')
    alias_relations: int = Field(default=0, description='ALIAS_OF / POSSIBLY_SAME 关系数')
    failed_chunks: int = Field(default=0, description='失败 chunk 数')
    warnings: int = Field(default=0, description='警告总数')


# ── LLM 单 chunk 抽取结果 ───────────────────────────────


class KbCodeBlockExt(BaseModel):
    """LLM 回填的代码块元数据（三轨，不含正文；按行号引用原文轨）。"""
    language: str = Field(default='', description='代码块语言')
    purpose: str = Field(default='', description='用途一句话')
    semantic_summary: str = Field(default='', description='语义摘要')
    actions: List[str] = Field(default_factory=list, description='行为枚举')
    targets: List[str] = Field(default_factory=list, description='目标')
    os_platform: List[str] = Field(default_factory=list, description='系统版本')
    runtime_deps: List[str] = Field(default_factory=list, description='运行时依赖')
    entrypoint: Optional[str] = Field(default=None, description='入口')
    dependencies: List[str] = Field(default_factory=list, description='依赖')
    line_start: int = Field(description='起始行号（1-based）')
    line_end: int = Field(description='结束行号（1-based）')
    executable_as_is: Optional[bool] = Field(default=None, description='原样可执行性（原文明确才填）')
    portability: str = Field(default='unknown', description='native|needs_runtime|legacy_only|not_executable|unknown')
    portability_notes: List[str] = Field(default_factory=list, description='可移植性说明')
    translation_candidates: List[str] = Field(default_factory=list, description='可翻译语言名（不含代码）')
    entry_ref: Optional[str] = Field(default=None, description='关联条目（canonical_name / cve / entry_id）')
    sensitivity: str = Field(default='internal', description='public|internal|restricted')


class KbChunkExtraction(BaseModel):
    """LLM 单 chunk 抽取结果（仅 LLM 应返回的字段，宿主补 id/hash/合并）。"""
    summary: str = Field(default='', description='chunk 摘要')
    entries: List[KbEntryDraft] = Field(default_factory=list, description='条目草案列表')
    relations: List[KbRelation] = Field(default_factory=list, description='实体/条目关系（不含 relation_id/chunk_id，宿主补）')
    code_blocks: List[KbCodeBlockExt] = Field(default_factory=list, description='代码块三轨元数据')
    confidence: float = Field(default=0.0, description='抽取置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='原文缺失字段名')
    sensitivity: str = Field(default='internal', description='public|internal|restricted')
    evidence_quote: str = Field(default='', description='支撑结论的原文摘录')


# ── 顶层文档 ────────────────────────────────────────────


class KbDocument(BaseModel):
    """文档级 JSON 知识库（顶层模型，schema 2.0）。"""
    schema_version: str = Field(default='2.0', description='schema 版本')
    doc_id: str = Field(description='文档唯一 id')
    source: KbSource = Field(description='来源文件元数据')
    extractor: KbExtractor = Field(description='抽取器信息')
    title: str = Field(description='文档标题（首个 H1 或文件名 stem）')
    summary: str = Field(default='', description='文档级摘要（由前 3 个成功 chunk 摘要聚合）')
    entries: List[KbEntry] = Field(default_factory=list, description='条目列表（一等实体）')
    chunks: List["KbChunk"] = Field(default_factory=list, description='chunk 列表')
    code_blocks: List[KbCodeBlock] = Field(default_factory=list, description='代码块列表（三轨）')
    derived_code: List[KbDerivedCode] = Field(default_factory=list, description='派生代码（默认空）')
    relations: List[KbRelation] = Field(default_factory=list, description='合法关系（去重、含 relation_id）')
    warnings: List[KbWarning] = Field(default_factory=list, description='警告列表')
    stats: KbStats = Field(default_factory=KbStats, description='统计信息')


class KbChunk(BaseModel):
    """Markdown 的一个分块及其抽取结果（实体主体下沉到 KbEntry，chunk 保留引用）。"""
    chunk_id: str = Field(description='chunk 唯一 id')
    heading_path: List[str] = Field(default_factory=list, description='从 H1 到当前标题的路径')
    line_start: int = Field(description='起始行号（1-based）')
    line_end: int = Field(description='结束行号（1-based）')
    text_hash: str = Field(description='chunk 文本 sha256 摘要')
    summary: str = Field(default='', description='chunk 摘要')
    entry_ids: List[str] = Field(default_factory=list, description='本 chunk 贡献的条目 entry_id')
    code_block_ids: List[str] = Field(default_factory=list, description='本 chunk 内代码块 code_id')
    relation_ids: List[str] = Field(default_factory=list, description='本 chunk 内合法关系 relation_id')
    entities: KbEntities = Field(default_factory=KbEntities, description='chunk 级多锚点实体')
    confidence: float = Field(default=0.0, description='抽取置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='原文缺失字段名')
    sensitivity: str = Field(default='internal', description='public|internal|restricted')
    extraction_status: str = Field(default='ok', description='ok|failed|partial')
    evidence_quote: str = Field(default='', description='支撑结论的原文摘录')
    error: Optional[str] = Field(default=None, description='抽取失败原因（失败时）')


# 修正前向引用：KbChunk 在 KbDocument 之后定义，需重建 KbDocument 的 chunk 列表类型
KbDocument.model_rebuild()
