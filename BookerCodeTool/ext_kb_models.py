# -*- coding: utf-8 -*-
"""ext-kb 子命令的 Pydantic 数据模型。

从 Markdown 抽取的结构化安全知识库（JSON），所有字段带 `description`。
顶层模型：`KbDocument`；LLM 抽取结果：`KbChunkExtraction`。
"""

from pydantic import BaseModel, Field
from typing import *


class KbSource(BaseModel):
    """来源 Markdown 文件的元数据。"""
    path: str = Field(description='来源 Markdown 文件路径')
    content_hash: str = Field(description='内容 sha256 摘要，形如 sha256:<hex>')
    size: int = Field(description='文件字节数')
    mtime: float = Field(description='文件最后修改时间（Unix 时间戳）')
    trust_level: str = Field(default='internal', description='来源信任级别，写入 source.trust_level')


class KbExtractor(BaseModel):
    """生成该知识库的抽取器信息。"""
    name: str = Field(default='ext-kb', description='抽取器名称')
    version: str = Field(description='工具版本')
    model: str = Field(description='使用的 LLM 模型名')
    prompt_version: str = Field(description='提示词模板版本')
    generated_at: str = Field(description='生成时间（ISO8601）')


class KbEntities(BaseModel):
    """chunk 级实体集合，各字段去重后的列表。"""
    cve: List[str] = Field(default_factory=list, description='CVE 编号列表')
    cwe: List[str] = Field(default_factory=list, description='CWE 编号列表')
    attack_technique: List[str] = Field(default_factory=list, description='攻击技术（如 MITRE ATT&CK）')
    product: List[str] = Field(default_factory=list, description='受影响产品名')
    version_range: List[str] = Field(default_factory=list, description='受影响版本区间')
    protocol: List[str] = Field(default_factory=list, description='相关协议')
    port: List[str] = Field(default_factory=list, description='相关端口')
    tool: List[str] = Field(default_factory=list, description='相关工具')
    actor: List[str] = Field(default_factory=list, description='攻击者/角色')


class KbRelation(BaseModel):
    """实体间关系（有向边）。"""
    source_type: str = Field(description='源实体类型，如 cve|cwe|product|tool|actor')
    source_id: str = Field(description='源实体标识')
    type: str = Field(description='关系类型，如 AFFECTS|HAS_CWE|USES_TECHNIQUE|REQUIRES|MITIGATED_BY|RELATES_TO')
    target_type: str = Field(description='目标实体类型')
    target_id: str = Field(description='目标实体标识')
    chunk_id: str = Field(default='', description='关系所在 chunk 的 id（宿主回填）')
    confidence: float = Field(default=0.0, description='关系置信度 0~1')


class KbCodeBlockExt(BaseModel):
    """LLM 回填的代码块元数据（按行号引用，不含正文）。"""
    language: str = Field(default='', description='代码块语言')
    purpose: str = Field(default='', description='代码块用途一句话描述')
    entrypoint: Optional[str] = Field(default=None, description='代码块入口函数/方法名')
    dependencies: List[str] = Field(default_factory=list, description='代码块依赖项')
    line_start: int = Field(description='代码块起始行号（1-based）')
    line_end: int = Field(description='代码块结束行号（1-based）')
    sensitivity: str = Field(default='internal', description='敏感度：public|internal|restricted')


class KbCodeBlock(BaseModel):
    """确定性代码块（正文来自源文件，LLM 只回填元数据）。"""
    code_id: str = Field(description='代码块 id')
    chunk_id: str = Field(default='', description='代码块所属 chunk 的 id')
    language: str = Field(default='', description='代码块语言')
    purpose: str = Field(default='', description='代码块用途（LLM 回填）')
    entrypoint: Optional[str] = Field(default=None, description='入口（LLM 回填）')
    dependencies: List[str] = Field(default_factory=list, description='依赖（LLM 回填）')
    line_start: int = Field(description='起始行号（1-based）')
    line_end: int = Field(description='结束行号（1-based）')
    content_hash: str = Field(description='代码正文 sha256 摘要')
    content: Optional[str] = Field(default=None, description='代码正文（--no-code-content 时为 None）')
    sensitivity: str = Field(default='internal', description='敏感度：public|internal|restricted')


class KbChunk(BaseModel):
    """Markdown 的一个分块及其抽取结果。"""
    chunk_id: str = Field(description='chunk 唯一 id')
    heading_path: List[str] = Field(default_factory=list, description='从 H1 到当前标题的路径')
    line_start: int = Field(description='起始行号（1-based）')
    line_end: int = Field(description='结束行号（1-based）')
    text_hash: str = Field(description='chunk 文本 sha256 摘要')
    summary: str = Field(default='', description='chunk 摘要')
    entities: KbEntities = Field(default_factory=KbEntities, description='chunk 级实体')
    preconditions: List[str] = Field(default_factory=list, description='前置条件')
    impact: Optional[str] = Field(default=None, description='影响/后果')
    detection: List[str] = Field(default_factory=list, description='检测方法')
    mitigation: List[str] = Field(default_factory=list, description='缓解措施')
    code_block_ids: List[str] = Field(default_factory=list, description='chunk 内代码块 code_id 列表')
    relations: List[KbRelation] = Field(default_factory=list, description='chunk 内实体关系')
    confidence: float = Field(default=0.0, description='抽取置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='原文缺失的字段名列表')
    sensitivity: str = Field(default='internal', description='敏感度：public|internal|restricted')
    extraction_status: str = Field(default='ok', description='抽取状态：ok|failed|partial')
    evidence_quote: str = Field(default='', description='支撑结论的原文摘录')
    error: Optional[str] = Field(default=None, description='抽取失败原因（失败时）')


class KbWarning(BaseModel):
    """处理过程中的警告。"""
    chunk_id: Optional[str] = Field(default=None, description='相关 chunk id（可空）')
    code: str = Field(description='警告码，如 llm_parse_failed|code_block_range_mismatch|relation_entity_missing')
    message: str = Field(description='警告说明')


class KbStats(BaseModel):
    """文档级统计。"""
    chunks: int = Field(default=0, description='chunk 总数')
    code_blocks: int = Field(default=0, description='代码块总数')
    relations: int = Field(default=0, description='合法关系总数')
    failed_chunks: int = Field(default=0, description='失败 chunk 数')
    warnings: int = Field(default=0, description='警告总数')


class KbDocument(BaseModel):
    """文档级 JSON 知识库（顶层模型）。"""
    schema_version: str = Field(default='1.0', description='schema 版本')
    doc_id: str = Field(description='文档唯一 id')
    source: KbSource = Field(description='来源文件元数据')
    extractor: KbExtractor = Field(description='抽取器信息')
    title: str = Field(description='文档标题（首个 H1 或文件名 stem）')
    summary: str = Field(default='', description='文档级摘要（由前若干个成功 chunk 摘要聚合）')
    entities: KbEntities = Field(default_factory=KbEntities, description='文档级实体（各 chunk 去重合并）')
    chunks: List[KbChunk] = Field(default_factory=list, description='chunk 列表')
    code_blocks: List[KbCodeBlock] = Field(default_factory=list, description='代码块列表')
    relations: List[KbRelation] = Field(default_factory=list, description='文档级合法关系（去重）')
    warnings: List[KbWarning] = Field(default_factory=list, description='警告列表')
    stats: KbStats = Field(default_factory=KbStats, description='统计信息')


class KbChunkExtraction(BaseModel):
    """LLM 单 chunk 抽取结果（仅 LLM 应返回的字段，宿主负责补 id/hash）。"""
    summary: str = Field(default='', description='chunk 摘要')
    entities: KbEntities = Field(default_factory=KbEntities, description='实体集合')
    preconditions: List[str] = Field(default_factory=list, description='前置条件')
    impact: Optional[str] = Field(default=None, description='影响/后果')
    detection: List[str] = Field(default_factory=list, description='检测方法')
    mitigation: List[str] = Field(default_factory=list, description='缓解措施')
    code_blocks: List[KbCodeBlockExt] = Field(default_factory=list, description='代码块元数据引用')
    relations: List[KbRelation] = Field(default_factory=list, description='实体关系（不含 chunk_id，宿主回填）')
    confidence: float = Field(default=0.0, description='抽取置信度 0~1')
    missing_fields: List[str] = Field(default_factory=list, description='原文缺失字段名')
    sensitivity: str = Field(default='internal', description='敏感度：public|internal|restricted')
    evidence_quote: str = Field(default='', description='支撑结论的原文摘录')
