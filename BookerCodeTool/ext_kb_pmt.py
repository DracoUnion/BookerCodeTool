# -*- coding: utf-8 -*-
"""ext-kb 子命令提示词模板（v2：多锚点条目 + 三轨代码块 + 派生代码）。

所有模板为全局多行字符串常量，名称 `{XXX}_PMT`，带 `{...}` 占位符。
JSON 输出强调用三个反引号包裹。全部为中文。
"""

EXT_KB_PROMPT_VERSION = "ext-kb-v2"


EXT_KB_CHUNK_PMT = """你是安全知识抽取器。只从给定 Markdown 片段中抽取原文明确出现的事实。
禁止推断、禁止补全、禁止生成新的 POC/EXP 代码或攻击命令。
代码块只引用原文行号与元数据，不得改写、翻译或补全代码正文。

【漏洞身份规则】
1. 不要以 CVE 为唯一身份。很多技术书籍没有 CVE，这是正常的。
2. 每个漏洞/技术单元输出一个 entry，entry 至少包含 canonical_name。
3. cve 有则填，没有填 [] 并在 missing_fields 写 "cve"；不得因此丢弃条目。
4. 无 CVE 时尽量抽取替代锚点：affected_products、version_range、attack_surface、
   platform、prerequisites、effects、fingerprints、function_or_api、aliases。
5. canonical_name 用原文中的技术名称或标题，不要自造 CVE 式命名。
6. 同一利用方式多处出现合并为一个 entry，别名放 aliases；
   不同利用方式拆成多个 entry，共享同一 cve（如有）。
7. 若两个条目的名称或攻击面高度重叠但 CVE 不同，不要合并，
   输出 relation type=ALIAS_OF 或 POSSIBLY_SAME 并给 confidence。

【代码块规则】
1. 代码块只引用原文行号与元数据，严禁改写、翻译、补全代码正文。
2. 对每个代码块抽取：
   - language：vbs/bat/cmd/ps1/py/sh/其他
   - purpose：一句话说明用途；原文未说明填 "unknown"，不要猜
   - semantic_summary：用现代语言描述它做了什么，不写代码
   - actions：从枚举选 registry_write/registry_read/file_write/file_read/
     process_spawn/service_create/scheduled_task/wmi_query/com_object/
     network_connect/dll_load/env_var/user_account/other
   - targets：注册表路径/文件路径/WMI 类名/COM ProgID/URL/进程名/服务名
   - os_platform：原文明确提到的系统版本
   - runtime_deps：wscript/cscript/cmd.exe/powershell/python2 等
   - executable_as_is：原文有明确说明才填 true/false，否则 null
   - portability：native|needs_runtime|legacy_only|not_executable|unknown
   - portability_notes：运行时是否现代系统仍默认提供、是否常被 EDR 拦截等
   - translation_candidates：仅填语言名数组，如 ["powershell","python"]；
     不要输出翻译后的代码
3. VBS/BAT/CMD 等古早语言，语义抽取优先级高于语法细节。

【字段缺失规则】
原文不存在则填 null 或 []，并写入 missing_fields。禁止猜测版本号、端口、CVE。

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
  "entries": [
    {
      "canonical_name": "string",
      "aliases": [],
      "cve": [],
      "cwe": [],
      "attack_technique": [],
      "entry_type": "vuln|technique|misconfig|exposure|tool_abuse|unknown",
      "affected_products": [],
      "version_range": [],
      "attack_surface": [],
      "platform": [],
      "prerequisites": [],
      "effects": [],
      "fingerprints": [],
      "function_or_api": [],
      "references": [],
      "code_block_refs": [{"line_start": 0, "line_end": 0, "purpose": "string"}],
      "confidence": 0.0,
      "missing_fields": []
    }
  ],
  "relations": [
    {
      "source_type": "entry|cve|cwe|attack_technique|product|tool|actor|surface|fingerprint|runtime|action",
      "source_id": "string",
      "type": "AFFECTS|REQUIRES|PRODUCES|MATCHES|USES|ALIAS_OF|POSSIBLY_SAME|HAS_CVE|RELATES_TO|IMPLEMENTS|TARGETS|OBSERVABLE_AS",
      "target_type": "string",
      "target_id": "string",
      "confidence": 0.0
    }
  ],
  "code_blocks": [
    {"language": "string", "purpose": "string", "semantic_summary": "string",
     "actions": [], "targets": [], "os_platform": [], "runtime_deps": [],
     "entrypoint": null, "dependencies": [], "line_start": 0, "line_end": 0,
     "executable_as_is": null, "portability": "unknown",
     "portability_notes": [], "translation_candidates": [],
     "entry_ref": "string|null", "sensitivity": "public|internal|restricted"}
  ],
  "confidence": 0.0,
  "missing_fields": [],
  "sensitivity": "public|internal|restricted",
  "evidence_quote": "原文中最能支撑结论的一句摘录"
}
```
"""


EXT_KB_TRANSLATE_PMT = """你是代码语义迁移助手。把给定古早代码块翻译为 {target_language}，
只用于知识库派生轨，不用于直接执行。
要求：
1. 保留 semantic_summary 描述的核心行为；无法等价实现的行为写入 semantics_dropped。
2. 在 risk_notes 说明行为差异、依赖变化、现代系统上的可执行性变化。
3. 输出 JSON：{"content": "string", "semantics_preserved": [], "semantics_dropped": [], "risk_notes": [], "confidence": 0.0}
4. 不要添加原文没有的持久化、规避、提权逻辑。

原文语言：{language}
semantic_summary：{semantic_summary}
actions：{actions}
targets：{targets}
原文代码：
{code}
"""
