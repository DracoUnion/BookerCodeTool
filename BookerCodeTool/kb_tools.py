# -*- coding: utf-8 -*-
"""KbMixin：只读知识库工具，供 PentestTools 合并进入 pentest 工具调用循环。

所有 tool_kb_* 方法只读（SQLite 用 mode=ro 打开）、不联网、不执行规则、不写源数据；
返回统一 evidence dict，并在返回前做上下文预算裁剪；索引缺失或禁用时降级
返回 items=[] + warnings，不抛异常。

统一返回契约：
{
  "evidence_id": "kb_<source>_<hash>",
  "source": "security-kg|cve2capec|rules|uvid|stats|search",
  "query": {...},            # 回显入参
  "items": [...],            # 裁剪后的证据
  "truncated": False,
  "license": "apache-2.0|mixed|mit|unknown|...",
  "warnings": []
}
"""

import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
from os import path
from typing import Any, Dict, List, Optional, Set, Tuple

from .openai import base_schema, params_schema, str_list_schema

logger = logging.getLogger(__name__)

DEFAULT_INDEX_PATH = path.expanduser("~/.bookercode/kb/kb.sqlite")
DEFAULT_MAX_TOKENS = 1200

# 在线工具默认过滤的受限/无法识别许可；include_restricted_license=true 时放开。
RESTRICTED_LICENSE: Set[str] = {"elastic-2.0", "gpl-2.0", "unknown"}

_UVID_DEFAULT_FIELDS = [
    "cve", "security_summary", "attack_technique", "attack_detection",
    "attack_mitigation", "capec_execution_flow", "cwe_top25", "remediation_summary", "license",
]


def parse_allowlist(value: Optional[str]) -> Set[str]:
    """逗号分隔的许可列表 -> 小写集合。"""
    if not value:
        return set()
    return {x.strip().lower() for x in str(value).split(",") if x.strip()}


def _norm_license(v: Any) -> str:
    return (str(v or "").strip().lower()) or "unknown"


def _json_list(s: Any) -> List[str]:
    if s is None:
        return []
    if isinstance(s, (list, tuple, set)):
        vals = [str(x).strip() for x in s]
    elif isinstance(s, str):
        try:
            parsed = json.loads(s)
        except Exception:
            return [s.strip()] if s.strip() else []
        if isinstance(parsed, (list, tuple, set)):
            vals = [str(x).strip() for x in parsed]
        else:
            vals = [str(parsed).strip()]
    else:
        vals = [str(s).strip()]
    seen = set()
    out = []
    for x in vals:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _trim_meta_value(meta: Any) -> str:
    if meta is None:
        return ""
    if isinstance(meta, str):
        return meta
    if isinstance(meta, dict):
        obj = {k: meta[k] for k in ("references", "cvss", "confidence") if k in meta}
        return json.dumps(obj, ensure_ascii=False)
    return str(meta)


def _parse_meta(meta: Any) -> Any:
    """把 kg_spo.meta 解析为轻量 dict；失败返回 {}。"""
    trimmed = _trim_meta_value(meta)
    if not trimmed:
        return {}
    try:
        obj = json.loads(trimmed)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class KbMixin:
    _KB_TOOL_PARAMS: Dict[str, Dict[str, Any]] = {
        "tool_kb_stats": params_schema(),
        "tool_kb_search": params_schema(
            required=["query"],
            query=base_schema("string", "检索关键词或问题"),
            sources=str_list_schema("限定来源：security-kg|cve2capec|rules|uvid，缺省全部"),
            limit=base_schema("integer", "每个来源最多返回条数，默认 5，最大 10"),
        ),
        "tool_kb_lookup_cve": params_schema(
            required=["cve_id"],
            cve_id=base_schema("string", "CVE 编号，如 CVE-2024-1234"),
        ),
        "tool_kb_security_kg_neighbors": params_schema(
            required=["entity_id"],
            entity_id=base_schema("string", "实体 ID，如 CVE-2024-1234、CWE-89、T1059"),
            entity_type=base_schema("string", "可选：cve|cwe|capec|attack|d3fend|atlas|product"),
            predicate=base_schema("string", "可选，过滤关系类型"),
            limit=base_schema("integer", "默认 20，最大 50"),
        ),
        "tool_kb_security_kg_path": params_schema(
            required=["source_id", "target_id"],
            source_id=base_schema("string", "起点实体 ID"),
            target_id=base_schema("string", "终点实体 ID"),
            max_hops=base_schema("integer", "默认 3，最大 4"),
        ),
        "tool_kb_cve_chain": params_schema(
            required=["cve_id"],
            cve_id=base_schema("string", "CVE 编号"),
            include_raw=base_schema("boolean", "是否返回原始 JSON，默认 false"),
        ),
        "tool_kb_search_detection_rules": params_schema(
            query=base_schema("string", "关键字，如 powershell encoded"),
            rule_type=base_schema("string", "yara | sigma"),
            attck_technique=base_schema("string", "ATT&CK technique ID，如 T1059"),
            limit=base_schema("integer", "默认 10，最大 20"),
            include_restricted_license=base_schema("boolean", "是否包含 Elastic-2.0/GPL-2.0，默认 false"),
        ),
        "tool_kb_get_rule": params_schema(
            required=["rule_id"],
            rule_id=base_schema("string", "规则 ID（相对路径，如 sigma/process_creation/xxx.yml）"),
            max_lines=base_schema("integer", "默认 80，最大 120"),
        ),
        "tool_kb_get_uvid": params_schema(
            cve_id=base_schema("string", "CVE 编号"),
            cwe=base_schema("string", "CWE 编号"),
            attck_technique=base_schema("string", "ATT&CK technique ID"),
            fields=str_list_schema("返回字段子集，缺省核心字段"),
            limit=base_schema("integer", "默认 5，最大 10"),
        ),
    }

    # ════════════════════════════════════════════════════════════════════
    # 初始化（由 PentestTools.__init__ 显式调用，不定义 __init__ 避免 MRO 问题）
    # ════════════════════════════════════════════════════════════════════

    def _kb_init(self, args: Any) -> None:
        explicit_index = getattr(args, "kb_index", None) or None
        self.kb_index_path = (
            explicit_index
            or os.environ.get("KB_INDEX_PATH")
            or DEFAULT_INDEX_PATH
        )
        self.kb_disabled = bool(getattr(args, "kb_disable", False))
        try:
            self.kb_max_tokens = int(
                getattr(args, "kb_max_tokens", DEFAULT_MAX_TOKENS) or DEFAULT_MAX_TOKENS)
        except (TypeError, ValueError):
            self.kb_max_tokens = DEFAULT_MAX_TOKENS
        self.kb_license_allowlist = parse_allowlist(
            getattr(args, "kb_license_allowlist", ""))
        self._kb_conn: Optional[sqlite3.Connection] = None
        self.kb_available = False
        if self.kb_disabled:
            logger.warning("知识库工具已通过 --kb-disable 禁用")
            return
        if path.exists(self.kb_index_path):
            try:
                self._kb_conn = sqlite3.connect(
                    f"file:{self.kb_index_path}?mode=ro", uri=True)
                self._kb_conn.row_factory = sqlite3.Row
                self.kb_available = True
            except Exception as ex:
                logger.warning("打开知识库索引失败：%s", ex)
            return
        # 索引不存在
        if explicit_index:
            # 用户显式指定了不存在的索引路径，不自动构建，降级返回空
            logger.warning("知识库索引不存在：%s，tool_kb_* 将降级返回空",
                           self.kb_index_path)
            return
        # 用户未指定索引路径：自动从包内 asset/ 构建到临时目录，
        # 若临时索引已存在则复用，不重复构建
        tmp_index = self._build_index_from_asset()
        if tmp_index and path.exists(tmp_index):
            self.kb_index_path = tmp_index
            try:
                self._kb_conn = sqlite3.connect(
                    f"file:{tmp_index}?mode=ro", uri=True)
                self._kb_conn.row_factory = sqlite3.Row
                self.kb_available = True
                logger.info("已从包内 asset/ 构建知识库索引：%s", tmp_index)
            except Exception as ex:
                logger.warning("打开临时知识库索引失败：%s", ex)

    def _build_index_from_asset(self) -> Optional[str]:
        """从包内 asset/ 目录构建知识库索引到临时目录。

        临时目录取 $env:TMP/code-tool-pentest，索引保存为 kb.sqlite。
        返回索引文件路径，或 None（asset/ 缺失或构建失败）。
        """
        candidates = [
            # 首选：包内 asset/（实际资产所在，如 BookerCodeTool/asset/）
            path.abspath(path.join(path.dirname(__file__), "asset")),
            # 兜底：仓库根 asset/（任务书约定位置）
            path.abspath(path.join(path.dirname(path.dirname(__file__)), "asset")),
        ]
        asset_dir = None
        for c in candidates:
            if path.isdir(c):
                asset_dir = c
                break
        if asset_dir is None:
            logger.warning("未发现包内 asset/ 目录，知识库工具将降级返回空")
            return None
        tmp_root = path.join(os.environ.get("TMP", tempfile.gettempdir()), "code-tool-pentest")
        os.makedirs(tmp_root, exist_ok=True)
        out = path.join(tmp_root, "kb.sqlite")
        if path.exists(out):
            logger.info("临时知识库索引已存在，复用：%s", out)
            return out
        try:
            from .kb_index import build
            res = build(asset_dir=asset_dir, out=out, rebuild=True)
            if res.get("ok"):
                logger.info("从包内 asset/ 构建知识库索引到临时目录：%s", out)
                return out
            logger.warning("从包内 asset/ 构建知识库索引失败：%s", res)
        except Exception as ex:
            logger.exception("从包内 asset/ 构建知识库索引时出错：%s", ex)
        return None

    # ════════════════════════════════════════════════════════════════════
    # 内部帮助
    # ════════════════════════════════════════════════════════════════════

    def _kb_check(self, source: str) -> Tuple[bool, List[str]]:
        if self.kb_disabled:
            return False, ["kb_disabled"]
        if not self.kb_available or self._kb_conn is None:
            return False, [f"index_missing: {source}"]
        return True, []

    def _kb_required_error(self, provided: Dict[str, Any],
                           required: List[str]) -> Optional[Dict[str, Any]]:
        missing = [k for k in required if not provided.get(k)]
        if missing:
            return {"error": f"缺少必填参数: {', '.join(missing)}"}
        return None

    def _kb_evidence(self, source: str, query: Dict[str, Any],
                     items: List[Any], truncated: bool = False,
                     license: str = "unknown",
                     warnings: Optional[List[str]] = None,
                     error: Optional[str] = None) -> Dict[str, Any]:
        warnings = list(warnings or [])
        if error:
            warnings.append(error)
        payload = {"source": source, "query": query, "items": items}
        eid = hashlib.md5(
            json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        return {
            "evidence_id": f"kb_{source}_{eid}",
            "source": source,
            "query": query,
            "items": items,
            "truncated": bool(truncated),
            "license": license,
            "warnings": warnings,
        }

    def _kb_license_of_items(self, items: List[Dict[str, Any]]) -> str:
        lic: Set[str] = set()
        for it in items or []:
            if isinstance(it, dict) and it.get("license"):
                lic.add(_norm_license(it["license"]))
        if not lic:
            return "unknown"
        if len(lic) == 1:
            return next(iter(lic))
        return "mixed"

    def _kb_trim(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """上下文预算裁剪：按 kb_max_tokens（字符/3 近似 token）依次降级。"""
        budget_chars = max(1, int(self.kb_max_tokens)) * 3

        def size(r: Any) -> int:
            return len(json.dumps(r, ensure_ascii=False))

        if size(result) <= budget_chars:
            return result
        items = list(result.get("items") or [])
        # 1. 各 items 保留前一半
        if len(items) > 1:
            result["items"] = items[: max(1, len(items) // 2)]
            result["truncated"] = True
        if size(result) <= budget_chars:
            return result
        # 2. 删除 meta/raw/preview/content/data 等大字段
        for it in result.get("items") or []:
            if isinstance(it, dict):
                for k in ("meta", "raw", "preview", "content", "data"):
                    it.pop(k, None)
        if size(result) <= budget_chars:
            return result
        # 3. 仅保留 items[0] 与 warnings
        if result.get("items"):
            result["items"] = result["items"][:1]
        result["truncated"] = True
        result["suggested_limit"] = 1
        return result

    def _kb_return(self, result: Dict[str, Any]) -> Dict[str, Any]:
        return self._kb_trim(result)

    def _fts_available(self) -> bool:
        try:
            row = self._kb_conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='rules_fts'").fetchone()
            return bool(row and "fts5" in str(row[0]).lower())
        except sqlite3.Error:
            return False

    # ════════════════════════════════════════════════════════════════════
    # tool_kb_*
    # ════════════════════════════════════════════════════════════════════

    def tool_kb_stats(self) -> Dict[str, Any]:
        """索引概览：表行数、规则类型分布、CVE 年份、构建时间。"""
        source = "stats"
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, {}, [], warnings=warnings))
        try:
            cur = self._kb_conn.cursor()
            counts: Dict[str, int] = {}
            for t in ("kg_spo", "cve_chain", "rules", "uvid"):
                try:
                    counts[t] = cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                except sqlite3.Error:
                    counts[t] = 0
            rule_types: Dict[str, int] = {}
            try:
                for k, v in cur.execute("SELECT type, COUNT(*) FROM rules GROUP BY type"):
                    rule_types[k] = v
            except sqlite3.Error:
                pass
            cve_years: List[str] = []
            try:
                years = set()
                for (cve,) in cur.execute("SELECT cve FROM cve_chain"):
                    if cve and len(cve) >= 10 and cve[4:8].isdigit():
                        years.add(cve[4:8])
                cve_years = sorted(years)
            except sqlite3.Error:
                pass
            built_at = None
            try:
                row = cur.execute("SELECT value FROM meta WHERE key='built_at'").fetchone()
                built_at = row[0] if row else None
            except sqlite3.Error:
                pass
            item = {"counts": counts, "rule_types": rule_types,
                    "cve_years": cve_years, "built_at": built_at}
            return self._kb_return(
                self._kb_evidence(source, {}, [item], license="unknown"))
        except Exception as ex:
            logger.exception("tool_kb_stats 失败")
            return self._kb_return(
                self._kb_evidence(source, {}, [], warnings=[f"stats_error: {ex}"]))

    def tool_kb_search(self, query: str = "",
                       sources: Optional[List[str]] = None,
                       limit: int = 5) -> Dict[str, Any]:
        """统一关键词检索入口，按来源分组返回。"""
        source = "search"
        query = (query or "").strip()
        qparams = {"query": query, "sources": sources, "limit": limit}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        limit = max(1, min(int(limit or 5), 10))
        sources = list(sources or ["security-kg", "cve2capec", "rules", "uvid"])
        items: List[Dict[str, Any]] = []
        q_like = f"%{_escape_like(query)}%"
        cur = self._kb_conn.cursor()
        use_fts = self._fts_available()

        if "rules" in sources:
            try:
                ids: List[str] = []
                if use_fts and query:
                    try:
                        ids = [r[0] for r in cur.execute(
                            "SELECT rule_id FROM rules_fts WHERE rules_fts MATCH ? LIMIT ?",
                            (query, limit)).fetchall()]
                    except sqlite3.Error:
                        ids = []
                if not ids:
                    ids = [r[0] for r in cur.execute(
                        "SELECT rule_id FROM rules WHERE rule_id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' "
                        "OR preview LIKE ? ESCAPE '\\' OR attck_tags LIKE ? ESCAPE '\\' LIMIT ?",
                        (q_like, q_like, q_like, q_like, limit)).fetchall()]
                for rid in ids:
                    row = cur.execute("SELECT rule_id, name FROM rules WHERE rule_id=?",
                                      (rid,)).fetchone()
                    if row:
                        items.append({"source": "rules", "id": row["rule_id"],
                                      "summary": row["name"] or row["rule_id"]})
            except Exception as ex:
                logger.warning("rules 检索失败：%s", ex)

        if "cve2capec" in sources:
            try:
                like = q_like
                if query:
                    rows = cur.execute(
                        "SELECT cve, cwe, capec, attack FROM cve_chain "
                        "WHERE cve=? OR cwe LIKE ? ESCAPE '\\' OR capec LIKE ? ESCAPE '\\' "
                        "OR attack LIKE ? ESCAPE '\\' LIMIT ?",
                        (query.upper(), like, like, like, limit)).fetchall()
                else:
                    rows = cur.execute(
                        "SELECT cve, cwe, capec, attack FROM cve_chain LIMIT ?", (limit,)).fetchall()
                for r in rows:
                    items.append({"source": "cve2capec", "id": r["cve"],
                                  "summary": f"cwe={r['cwe'] or ''} capec={r['capec'] or ''} "
                                             f"attack={r['attack'] or ''}"})
            except Exception as ex:
                logger.warning("cve2capec 检索失败：%s", ex)

        if "uvid" in sources:
            try:
                if query:
                    rows = cur.execute(
                        "SELECT cve, data FROM uvid WHERE cve=? OR data LIKE ? ESCAPE '\\' LIMIT ?",
                        (query.upper(), q_like, limit)).fetchall()
                else:
                    rows = cur.execute("SELECT cve, data FROM uvid LIMIT ?", (limit,)).fetchall()
                for r in rows:
                    try:
                        data = json.loads(r["data"] or "{}")
                    except Exception:
                        data = {}
                    summary = str(data.get("security_summary", "") or "")[:120]
                    items.append({"source": "uvid", "id": r["cve"],
                                  "summary": summary or r["cve"]})
            except Exception as ex:
                logger.warning("uvid 检索失败：%s", ex)

        if "security-kg" in sources:
            try:
                rows = cur.execute(
                    "SELECT subject, predicate, object FROM kg_spo "
                    "WHERE subject LIKE ? ESCAPE '\\' OR object LIKE ? ESCAPE '\\' LIMIT ?",
                    (q_like, q_like, limit)).fetchall()
                for r in rows:
                    items.append({"source": "security-kg",
                                  "id": f"{r['subject']}::{r['predicate']}::{r['object']}",
                                  "summary": f"{r['subject']} -[{r['predicate']}]-> {r['object']}"})
            except Exception as ex:
                logger.warning("security-kg 检索失败：%s", ex)

        return self._kb_return(
            self._kb_evidence(source, qparams, items, license="mixed" if items else "unknown"))

    def tool_kb_lookup_cve(self, cve_id: str = "") -> Dict[str, Any]:
        """联合查 cve_chain + uvid + kg_spo(subject=cve_id)，返回聚合证据。"""
        source = "cve2capec"
        qparams = {"cve_id": cve_id}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        req_err = self._kb_required_error(qparams, ["cve_id"])
        if req_err:
            return self._kb_return(self._kb_evidence(source, qparams, [],
                                                     warnings=[req_err["error"]]))
        cve_id = str(cve_id).strip().upper()
        cur = self._kb_conn.cursor()
        item: Dict[str, Any] = {"cve": cve_id}
        lic: Set[str] = set()

        try:
            row = cur.execute(
                "SELECT cwe, capec, attack, d3fend, atlas FROM cve_chain WHERE cve=?",
                (cve_id,)).fetchone()
            if row:
                item["cwe"] = _json_list(row["cwe"])
                item["capec"] = _json_list(row["capec"])
                item["attack"] = _json_list(row["attack"])
                item["d3fend"] = _json_list(row["d3fend"])
                item["atlas"] = _json_list(row["atlas"])
        except Exception as ex:
            logger.warning("cve_chain 查询失败：%s", ex)

        try:
            urow = cur.execute("SELECT data FROM uvid WHERE cve=?", (cve_id,)).fetchone()
            if urow:
                try:
                    data = json.loads(urow["data"] or "{}")
                except Exception:
                    data = {}
                item["security_summary"] = data.get("security_summary", "")
                item["attack_detection"] = data.get("attack_detection")
                item["attack_mitigation"] = data.get("attack_mitigation")
                if data.get("license"):
                    lic.add(_norm_license(data["license"]))
        except Exception as ex:
            logger.warning("uvid 查询失败：%s", ex)

        triples: List[Dict[str, Any]] = []
        try:
            rows = cur.execute(
                "SELECT subject, predicate, object, object_type, meta FROM kg_spo "
                "WHERE subject=? OR object=? LIMIT 50", (cve_id, cve_id)).fetchall()
            for r in rows:
                triples.append({
                    "subject": r["subject"],
                    "predicate": r["predicate"],
                    "object": r["object"],
                    "object_type": r["object_type"],
                    "meta": _parse_meta(r["meta"]),
                })
        except Exception as ex:
            logger.warning("kg_spo 查询失败：%s", ex)
        item["kg_triples"] = triples

        return self._kb_return(
            self._kb_evidence(source, qparams, [item], truncated=False,
                              license=self._kb_license_of_items([item]) or "unknown",
                              warnings=warnings))

    def tool_kb_security_kg_neighbors(self, entity_id: str = "",
                                      entity_type: Optional[str] = None,
                                      predicate: Optional[str] = None,
                                      limit: int = 20) -> Dict[str, Any]:
        """查 kg_spo 中 subject=entity_id 或 object=entity_id 的邻居三元组。"""
        source = "security-kg"
        qparams = {"entity_id": entity_id, "entity_type": entity_type,
                   "predicate": predicate, "limit": limit}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        req_err = self._kb_required_error(qparams, ["entity_id"])
        if req_err:
            return self._kb_return(self._kb_evidence(source, qparams, [],
                                                     warnings=[req_err["error"]]))
        entity_id = str(entity_id).strip()
        limit = max(1, min(int(limit or 20), 50))
        cur = self._kb_conn.cursor()
        sql = ("SELECT subject, predicate, object, object_type, meta FROM kg_spo "
               "WHERE subject=? OR object=?")
        params: List[Any] = [entity_id, entity_id]
        if predicate:
            sql += " AND predicate=?"
            params.append(predicate)
        sql += " LIMIT ?"
        params.append(limit)
        items: List[Dict[str, Any]] = []
        try:
            for r in cur.execute(sql, params):
                items.append({
                    "subject": r["subject"],
                    "predicate": r["predicate"],
                    "object": r["object"],
                    "object_type": r["object_type"],
                    "meta": _parse_meta(r["meta"]),
                })
        except Exception as ex:
            logger.exception("security_kg_neighbors 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        return self._kb_return(
            self._kb_evidence(source, qparams, items, license="unknown", warnings=warnings))

    def tool_kb_security_kg_path(self, source_id: str = "", target_id: str = "",
                                 max_hops: int = 3) -> Dict[str, Any]:
        """在 kg_spo 上做有限跳数 BFS（subject->object），返回最多 5 条路径。"""
        source = "security-kg"
        qparams = {"source_id": source_id, "target_id": target_id, "max_hops": max_hops}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        req_err = self._kb_required_error(qparams, ["source_id", "target_id"])
        if req_err:
            return self._kb_return(self._kb_evidence(source, qparams, [],
                                                     warnings=[req_err["error"]]))
        source_id = str(source_id).strip()
        target_id = str(target_id).strip()
        try:
            max_hops = int(max_hops or 3)
        except (TypeError, ValueError):
            max_hops = 3
        if max_hops > 4:
            return self._kb_return(
                self._kb_evidence(source, qparams, [], license="unknown",
                                  warnings=["max_hops 不得超过 4"]))
        max_hops = max(1, min(max_hops, 4))
        cur = self._kb_conn.cursor()
        paths: List[List[Dict[str, str]]] = []
        visited = {source_id}
        frontier: List[Tuple[str, List[Dict[str, str]]]] = [(source_id, [])]
        hops = 0
        try:
            while frontier and hops < max_hops and len(visited) <= 2000 and len(paths) < 5:
                nxt: List[Tuple[str, List[Dict[str, str]]]] = []
                for node, path in frontier:
                    rows = cur.execute(
                        "SELECT subject, predicate, object FROM kg_spo WHERE subject=?",
                        (node,)).fetchall()
                    for r in rows:
                        triple = {"subject": r["subject"], "predicate": r["predicate"],
                                  "object": r["object"]}
                        new_path = path + [triple]
                        if r["object"] == target_id:
                            paths.append(new_path)
                            if len(paths) >= 5:
                                break
                        else:
                            obj = r["object"]
                            if obj not in visited:
                                visited.add(obj)
                                nxt.append((obj, new_path))
                    if len(paths) >= 5:
                        break
                frontier = nxt
                hops += 1
        except Exception as ex:
            logger.exception("security_kg_path 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        items = [{"path": p, "hops": len(p)} for p in paths[:5]]
        return self._kb_return(
            self._kb_evidence(source, qparams, items, license="unknown", warnings=warnings))

    def tool_kb_cve_chain(self, cve_id: str = "",
                          include_raw: bool = False) -> Dict[str, Any]:
        """单条 CVE 的 CWE->CAPEC->ATT&CK->D3FEND->ATLAS 映射链。"""
        source = "cve2capec"
        qparams = {"cve_id": cve_id, "include_raw": include_raw}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        req_err = self._kb_required_error(qparams, ["cve_id"])
        if req_err:
            return self._kb_return(self._kb_evidence(source, qparams, [],
                                                     warnings=[req_err["error"]]))
        cve_id = str(cve_id).strip().upper()
        cur = self._kb_conn.cursor()
        try:
            row = cur.execute(
                "SELECT cwe, capec, attack, d3fend, atlas, raw FROM cve_chain WHERE cve=?",
                (cve_id,)).fetchone()
        except Exception as ex:
            logger.exception("cve_chain 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        if not row:
            return self._kb_return(
                self._kb_evidence(source, qparams, [],
                                  warnings=[f"cve_not_found: {cve_id}"]))
        truncated = False
        item: Dict[str, Any] = {"cve": cve_id}
        for key, col in (("cwe", "cwe"), ("capec", "capec"), ("attack", "attack"),
                         ("d3fend", "d3fend"), ("atlas", "atlas")):
            vals = _json_list(row[col])
            if len(vals) > 10:
                vals = vals[:10]
                truncated = True
            item[key] = vals
        if include_raw:
            item["raw"] = (row["raw"] or "")[:2048]
        return self._kb_return(
            self._kb_evidence(source, qparams, [item], truncated=truncated,
                              license="unknown", warnings=warnings))

    def tool_kb_search_detection_rules(self, query: Optional[str] = None,
                                       rule_type: Optional[str] = None,
                                       attck_technique: Optional[str] = None,
                                       limit: int = 10,
                                       include_restricted_license: bool = False
                                       ) -> Dict[str, Any]:
        """检索 Sigma/YARA 规则；默认过滤 Elastic-2.0/GPL-2.0/unknown 许可。"""
        source = "rules"
        qparams = {"query": query, "rule_type": rule_type, "attck_technique": attck_technique,
                   "limit": limit, "include_restricted_license": include_restricted_license}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        limit = max(1, min(int(limit or 10), 20))
        cur = self._kb_conn.cursor()
        conds: List[str] = []
        params: List[Any] = []
        q_like = ""
        if query:
            q = str(query).strip()
            q_like = f"%{_escape_like(q)}%"
            if self._fts_available():
                try:
                    # 先用 FTS 候选，再下放到规则表做其它过滤
                    cand = [r[0] for r in cur.execute(
                        "SELECT rule_id FROM rules_fts WHERE rules_fts MATCH ?",
                        (q,)).fetchall()]
                    if cand:
                        placeholders = ",".join("?" for _ in cand)
                        conds.append(f"r.rule_id IN ({placeholders})")
                        params.extend(cand)
                    else:
                        conds.append("1=0")
                except sqlite3.Error:
                    conds.append("(r.rule_id LIKE ? ESCAPE '\\' OR r.name LIKE ? ESCAPE '\\' "
                                 "OR r.preview LIKE ? ESCAPE '\\' OR r.attck_tags LIKE ? ESCAPE '\\')")
                    params.extend([q_like, q_like, q_like, q_like])
            else:
                conds.append("(r.rule_id LIKE ? ESCAPE '\\' OR r.name LIKE ? ESCAPE '\\' "
                             "OR r.preview LIKE ? ESCAPE '\\' OR r.attck_tags LIKE ? ESCAPE '\\')")
                params.extend([q_like, q_like, q_like, q_like])
        if rule_type:
            conds.append("r.type=?")
            params.append(str(rule_type))
        if attck_technique:
            conds.append("r.attck_tags LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(str(attck_technique).upper())}%")
        sql = ("SELECT r.rule_id, r.type, r.name, r.attck_tags, r.license, r.origin, "
               "r.preview, r.file_path FROM rules r")
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        try:
            rows = cur.execute(sql, params).fetchall()
        except Exception as ex:
            logger.exception("search_detection_rules 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        items: List[Dict[str, Any]] = []
        for r in rows:
            lic = _norm_license(r["license"])
            if not include_restricted_license:
                if lic in RESTRICTED_LICENSE:
                    continue
                if self.kb_license_allowlist and lic not in self.kb_license_allowlist:
                    continue
            items.append({
                "rule_id": r["rule_id"],
                "type": r["type"],
                "name": r["name"],
                "attck_tags": _json_list(r["attck_tags"]),
                "license": lic,
                "origin": r["origin"],
                "content_preview": (r["preview"] or "").splitlines()[:20],
                "file_path": r["file_path"],
            })
            if len(items) >= limit:
                break
        if include_restricted_license:
            warnings.append("restricted_license_included")
        return self._kb_return(
            self._kb_evidence(source, qparams, items,
                              license=self._kb_license_of_items(items),
                              warnings=warnings))

    def _read_rule_content(self, file_path: str, max_lines: int) -> Tuple[Optional[str], bool]:
        """从 asset/ 或规则文件本身读取正文；不可读则返回 (None, False)。"""
        candidates: List[str] = []
        if file_path:
            candidates.append(path.join("asset", file_path))
            candidates.append(path.join(os.getcwd(), "asset", file_path))
            if path.isabs(file_path):
                candidates.append(file_path)
        seen: Set[str] = set()
        for c in candidates:
            if not c or c in seen:
                continue
            seen.add(c)
            if path.isfile(c):
                try:
                    with open(c, encoding="utf-8", errors="ignore") as f:
                        lines = f.read().splitlines()
                    return "\n".join(lines[:max_lines]), len(lines) > max_lines
                except OSError:
                    continue
        return None, False

    def tool_kb_get_rule(self, rule_id: str = "",
                         max_lines: int = 80) -> Dict[str, Any]:
        """按 rule_id 获取规则正文（截断，不执行规则）。"""
        source = "rules"
        qparams = {"rule_id": rule_id, "max_lines": max_lines}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        req_err = self._kb_required_error(qparams, ["rule_id"])
        if req_err:
            return self._kb_return(self._kb_evidence(source, qparams, [],
                                                     warnings=[req_err["error"]]))
        rule_id = str(rule_id).strip()
        try:
            max_lines = max(1, min(int(max_lines or 80), 120))
        except (TypeError, ValueError):
            max_lines = 80
        cur = self._kb_conn.cursor()
        try:
            row = cur.execute(
                "SELECT rule_id, type, name, attck_tags, license, origin, preview, file_path "
                "FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
        except Exception as ex:
            logger.exception("get_rule 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        if not row:
            return self._kb_return(
                self._kb_evidence(source, qparams, [],
                                  warnings=[f"rule_not_found: {rule_id}"]))
        lic = _norm_license(row["license"])
        content, truncated = self._read_rule_content(row["file_path"], max_lines)
        if content is None:
            content = row["preview"] or ""
            truncated = True
            warnings.append("full_content_unavailable")
        item = {
            "rule_id": row["rule_id"],
            "type": row["type"],
            "name": row["name"],
            "attck_tags": _json_list(row["attck_tags"]),
            "license": lic,
            "origin": row["origin"],
            "content": content,
            "truncated": bool(truncated),
            "file_path": row["file_path"],
        }
        return self._kb_return(
            self._kb_evidence(source, qparams, [item], truncated=truncated,
                              license=lic, warnings=warnings))

    def tool_kb_get_uvid(self, cve_id: Optional[str] = None,
                         cwe: Optional[str] = None,
                         attck_technique: Optional[str] = None,
                         fields: Optional[List[str]] = None,
                         limit: int = 5) -> Dict[str, Any]:
        """按条件查 UVID，data JSON 按 fields 裁剪。"""
        source = "uvid"
        qparams = {"cve_id": cve_id, "cwe": cwe, "attck_technique": attck_technique,
                   "fields": fields, "limit": limit}
        ok, warnings = self._kb_check(source)
        if not ok:
            return self._kb_return(self._kb_evidence(source, qparams, [], warnings=warnings))
        limit = max(1, min(int(limit or 5), 10))
        fields = list(fields or _UVID_DEFAULT_FIELDS)
        cur = self._kb_conn.cursor()
        conds: List[str] = []
        params: List[Any] = []
        blob_terms: List[str] = []
        if cve_id:
            conds.append("cve=?")
            params.append(str(cve_id).strip().upper())
        if cwe:
            blob_terms.append(str(cwe).strip().upper())
        if attck_technique:
            blob_terms.append(str(attck_technique).strip().upper())
        sql = "SELECT cve, data FROM uvid"
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        try:
            rows = cur.execute(sql, params).fetchall()
        except Exception as ex:
            logger.exception("get_uvid 查询失败")
            return self._kb_return(
                self._kb_evidence(source, qparams, [], warnings=[f"query_error: {ex}"]))
        items: List[Dict[str, Any]] = []
        for r in rows:
            try:
                data = json.loads(r["data"] or "{}")
            except Exception:
                data = {}
            if blob_terms:
                blob = json.dumps(data, ensure_ascii=False).upper()
                if not all(t in blob for t in blob_terms):
                    continue
            item = {k: data.get(k) for k in fields if k in data}
            if "license" in item:
                item["license"] = _norm_license(item["license"])
            if "security_summary" in item and isinstance(item["security_summary"], str):
                item["security_summary"] = item["security_summary"][:1500]
            items.append(item)
            if len(items) >= limit:
                break
        lic: Set[str] = set()
        for it in items:
            if isinstance(it, dict) and it.get("license"):
                lic.add(_norm_license(it["license"]))
        return self._kb_return(
            self._kb_evidence(source, qparams, items,
                              license=self._kb_license_of_items(items),
                              warnings=warnings))
