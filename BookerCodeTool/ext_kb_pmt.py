# -*- coding: utf-8 -*-
"""ext-kb 子命令提示词模板。

所有模板为全局多行字符串常量，名称 `{XXX}_PMT`，带 `{...}` 占位符。
JSON 输出强调用三个反引号包裹。全部为中文。
"""

EXT_KB_PROMPT_VERSION = "ext-kb-v1"


EXT_KB_CHUNK_PMT = """你是安全知识抽取器。只从给定 Markdown 片段中抽取原文明确出现的事实。
禁止推断、禁止补全、禁止生成新的 POC/EXP 代码或攻击命令。
代码块只引用原文行号与元数据，不得改写 payload。
若字段在原文不存在，填 null 或空数组，并写入 missing_fields。
含具体利用细节的代码块标记 sensitivity=restricted。

source_uri: {source_uri}
heading_path: {heading_path}
trust_level: {trust_level}
line_start: {line_start}
line_end: {line_end}

content:
{chunk_text}

只输出 JSON，用三反引号包裹：
```
{
  "summary": "string",
  "entities": {
    "cve": [], "cwe": [], "attack_technique": [], "product": [],
    "version_range": [], "protocol": [], "port": [], "tool": [], "actor": []
  },
  "preconditions": [],
  "impact": null,
  "detection": [],
  "mitigation": [],
  "code_blocks": [
    {
      "language": "string",
      "purpose": "string",
      "entrypoint": null,
      "dependencies": [],
      "line_start": 0,
      "line_end": 0,
      "sensitivity": "public|internal|restricted"
    }
  ],
  "relations": [
    {
      "source_type": "cve|cwe|attack_technique|product|tool|actor",
      "source_id": "string",
      "type": "AFFECTS|HAS_CWE|USES_TECHNIQUE|REQUIRES|MITIGATED_BY|RELATES_TO",
      "target_type": "string",
      "target_id": "string",
      "confidence": 0.0
    }
  ],
  "confidence": 0.0,
  "missing_fields": [],
  "sensitivity": "public|internal|restricted",
  "evidence_quote": "原文中最能支撑结论的一句摘录"
}
```
"""
