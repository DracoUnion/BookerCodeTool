# -*- coding: utf-8 -*-
"""知识库索引构建与 tool_kb_* 测试（合成微型 asset，不联网、不依赖真实资产）。

运行：python -m unittest tests.test_kb -v
"""

import glob
import gzip
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from argparse import Namespace

import pyarrow as pa
import pyarrow.parquet as pq

from BookerCodeTool.kb_index import build, stats, build_from_args, DEFAULT_INDEX_PATH
from BookerCodeTool.kb_tools import KbMixin, parse_allowlist

ASSET_ROOT = tempfile.mkdtemp(prefix="kb_test_asset_")
INDEX_PATH = os.path.join(tempfile.mkdtemp(prefix="kb_test_index_"), "kb.sqlite")


def _write_tgz(fp, items):
    with tarfile.open(fp, "w:gz") as tar:
        for name, data in items.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o644
            tar.addfile(ti, io.BytesIO(data))


def make_assets(root):
    os.makedirs(root, exist_ok=True)
    # security-kg parquet
    table = pa.table({
        "subject": ["CVE-2024-0001", "CWE-89", "T1190", "CVE-2024-0001"],
        "predicate": ["has_cwe", "capec_uses", "exploits", "detected_by"],
        "object": ["CWE-89", "CAPEC-66", "CVE-2024-0001", "sigma_rule_1"],
        "object_type": ["cwe", "capec", "attack", "sigma"],
        "meta": [{"cvss": 8.1, "references": ["r1"], "confidence": 0.9}, {}, {}, {}],
    })
    pq.write_table(table, os.path.join(root, "security-kg.part-001.parquet"))
    # CVE2CAPEC：正常记录
    rec = {
        "cve_id": "CVE-2024-0001",
        "cwe_ids": ["CWE-89"],
        "capec_ids": ["CAPEC-66"],
        "attack_techniques": ["T1190"],
        "d3fend_ids": ["D3FEND-1"],
        "atlas_ids": ["ATLAS-1"],
    }
    with gzip.open(os.path.join(root, "CVE-2024.jsonl.gz"), "wt", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    # CVE-2027 空文件：导入时应跳过不报错
    with gzip.open(os.path.join(root, "CVE-2027.jsonl.gz"), "wt", encoding="utf-8") as f:
        pass
    # sigma.tgz：MIT 规则 + Elastic-2.0 规则
    _write_tgz(os.path.join(root, "sigma.tgz"), {
        "sigma/web_shell.yml": (
            "title: Web Shell\n"
            "id: sigma-1\n"
            "tags:\n  - attack.t1190\n  - attack.t1059\n"
            "author: test\nlicense: MIT\n"
        ).encode("utf-8"),
        "sigma/elastic_rule.yml": (
            "title: Elastic Rule\n"
            "id: sigma-2\n"
            "tags:\n  - attack.t1001\n"
            "author: test\nlicense: Elastic-2.0\n"
        ).encode("utf-8"),
    })
    # yara.tgz：无 license（unknown）
    _write_tgz(os.path.join(root, "yara.tgz"), {
        "yara/rule1.yar": (
            'rule test_rule {\n'
            ' meta:\n'
            '   author = "test"\n'
            ' condition:\n   true\n'
        ).encode("utf-8"),
    })
    # uvid.tgz
    _write_tgz(os.path.join(root, "uvid.tgz"), {
        "uvid_v3.jsonl": (json.dumps({
            "cve": "CVE-2024-0001",
            "security_summary": "x" * 5000,
            "attack_detection": "detect via process creation",
            "attack_mitigation": "patch and monitor",
            "license": "MIT",
        }) + "\n").encode("utf-8"),
    })


class _Kb(KbMixin):
    def __init__(self, index_path):
        args = Namespace(kb_index=index_path, kb_disable=False,
                         kb_max_tokens=1200, kb_license_allowlist="")
        self._kb_init(args)


class TestBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        make_assets(ASSET_ROOT)
        res = build(asset_dir=ASSET_ROOT, out=INDEX_PATH, rebuild=True)
        cls.build_res = res

    def test_build_counts_positive(self):
        res = self.build_res
        self.assertTrue(res["ok"], res)
        self.assertGreater(res["counts"]["kg_spo"], 0)
        self.assertGreater(res["counts"]["cve_chain"], 0)
        self.assertGreater(res["counts"]["rules"], 0)
        self.assertGreater(res["counts"]["uvid"], 0)

    def test_stats(self):
        st = stats(INDEX_PATH)
        self.assertTrue(st["exists"])
        for t in ("kg_spo", "cve_chain", "rules", "uvid"):
            self.assertGreater(st["tables"][t], 0, t)
        self.assertIn("fts5", st["meta"])
        self.assertIn("2024", st["cve_years"])

    def test_idempotent_skip(self):
        res = build(asset_dir=ASSET_ROOT, out=INDEX_PATH)  # 不加 --rebuild
        self.assertTrue(res.get("skipped"), res)

    def test_rebuild_forces(self):
        res = build(asset_dir=ASSET_ROOT, out=INDEX_PATH, rebuild=True)
        self.assertFalse(res.get("skipped"))
        self.assertTrue(res["ok"])

    def test_build_from_args(self):
        args = Namespace(kb_index=INDEX_PATH, kb_asset_dir=ASSET_ROOT,
                         kb_license_allowlist="", kb_exclude_license="",
                         kb_max_preview_lines=40)
        res = build_from_args(args)
        self.assertTrue(res["ok"])


class TestParseAllowlist(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(parse_allowlist("MIT, Apache-2.0 "), {"mit", "apache-2.0"})
        self.assertEqual(parse_allowlist(""), set())
        self.assertEqual(parse_allowlist(None), set())


class TestToolsDegraded(unittest.TestCase):
    """索引缺失时各工具返回 items=[] + warnings，不抛异常。"""

    def setUp(self):
        self.kb = _Kb("/nonexistent/does-not-exist.sqlite")
        self.assertFalse(self.kb.kb_available)

    def test_all_tools_degrade(self):
        for name in ("tool_kb_stats", "tool_kb_search", "tool_kb_lookup_cve",
                     "tool_kb_security_kg_neighbors", "tool_kb_security_kg_path",
                     "tool_kb_cve_chain", "tool_kb_search_detection_rules",
                     "tool_kb_get_rule", "tool_kb_get_uvid"):
            meth = getattr(self.kb, name)
            res = meth(**({"cve_id": "CVE-2024-0001"} if name in
                          ("tool_kb_lookup_cve", "tool_kb_cve_chain") else {}))
            self.assertIsInstance(res, dict, name)
            self.assertEqual(res["items"], [], name)
            self.assertTrue(res["warnings"], name)


class TestTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = _Kb(INDEX_PATH)
        assert cls.kb.kb_available, "知识库索引应可用"

    def test_params_keys_match_methods(self):
        methods = {m for m in dir(KbMixin)
                   if m.startswith("tool_kb_") and callable(getattr(KbMixin, m))}
        self.assertEqual(set(KbMixin._KB_TOOL_PARAMS.keys()), methods)

    def test_lookup_cve_aggregates(self):
        res = self.kb.tool_kb_lookup_cve("CVE-2024-0001")
        self.assertEqual(res["items"][0]["cve"], "CVE-2024-0001")
        item = res["items"][0]
        for k in ("cwe", "capec", "attack", "d3fend", "atlas",
                  "security_summary", "attack_detection", "attack_mitigation", "kg_triples"):
            self.assertIn(k, item, k)
        self.assertIn("CWE-89", item["cwe"])
        self.assertIn("CAPEC-66", item["capec"])
        self.assertIn("T1190", item["attack"])
        self.assertTrue(any(t["predicate"] == "has_cwe" for t in item["kg_triples"]))
        self.assertEqual(res["source"], "cve2capec")

    def test_cve_chain(self):
        res = self.kb.tool_kb_cve_chain("CVE-2024-0001")
        item = res["items"][0]
        self.assertEqual(item["cwe"], ["CWE-89"])
        self.assertEqual(item["attack"], ["T1190"])
        self.assertFalse(res["truncated"])
        res2 = self.kb.tool_kb_cve_chain("CVE-2024-0001", include_raw=True)
        self.assertIn("raw", res2["items"][0])
        self.assertLessEqual(len(res2["items"][0]["raw"]), 2048)
        # 不存在的 CVE
        res3 = self.kb.tool_kb_cve_chain("CVE-9999-9999")
        self.assertEqual(res3["items"], [])
        self.assertTrue(res3["warnings"])

    def test_kg_neighbors(self):
        res = self.kb.tool_kb_security_kg_neighbors("CWE-89", limit=20)
        self.assertGreaterEqual(len(res["items"]), 1)
        for it in res["items"]:
            self.assertIn("subject", it)
            self.assertIn("predicate", it)
            self.assertIn("object", it)
            self.assertIn("object_type", it)
            self.assertIn("meta", it)

    def test_kg_path(self):
        # 超过 4 跳被拒绝
        res = self.kb.tool_kb_security_kg_path("CVE-2024-0001", "CAPEC-66", max_hops=5)
        self.assertEqual(res["items"], [])
        self.assertTrue(any("max_hops" in w for w in res["warnings"]))
        # 正常路径：CVE-2024-0001 -> CWE-89 -> CAPEC-66
        res = self.kb.tool_kb_security_kg_path("CVE-2024-0001", "CAPEC-66", max_hops=3)
        self.assertLessEqual(len(res["items"]), 5)
        for it in res["items"]:
            self.assertLessEqual(it["hops"], 3)
            self.assertEqual(it["path"][-1]["object"], "CAPEC-66")

    def test_search_rules_license_filter(self):
        res = self.kb.tool_kb_search_detection_rules(query="shell")
        licenses = {it["license"] for it in res["items"]}
        self.assertNotIn("elastic-2.0", licenses)
        self.assertNotIn("unknown", licenses)
        ids = {it["rule_id"] for it in res["items"]}
        self.assertIn("sigma/web_shell.yml", ids)
        self.assertNotIn("sigma/elastic_rule.yml", ids)

        res2 = self.kb.tool_kb_search_detection_rules(
            query="rule", include_restricted_license=True)
        ids2 = {it["rule_id"] for it in res2["items"]}
        self.assertIn("sigma/elastic_rule.yml", ids2)
        self.assertIn("restricted_license_included", res2["warnings"])
        for it in res2["items"]:
            if it["rule_id"] == "sigma/elastic_rule.yml":
                self.assertEqual(it["license"], "elastic-2.0")

        # rule_type 过滤
        res3 = self.kb.tool_kb_search_detection_rules(rule_type="yara",
                                                      include_restricted_license=True)
        self.assertTrue(all(it["type"] == "yara" for it in res3["items"]))

    def test_get_rule(self):
        # 资产未解压：回退 preview，truncated=True，warning full_content_unavailable
        res = self.kb.tool_kb_get_rule("sigma/web_shell.yml", max_lines=1)
        item = res["items"][0]
        self.assertEqual(item["rule_id"], "sigma/web_shell.yml")
        self.assertEqual(item["license"], "mit")
        self.assertTrue(item["truncated"])
        self.assertIn("full_content_unavailable", res["warnings"])
        # max_lines 截断走 preview 总行数判断：preview 只有若干行，max_lines=1 时按截断处理
        res2 = self.kb.tool_kb_get_rule("sigma/web_shell.yml", max_lines=100)
        self.assertEqual(res2["items"][0]["license"], "mit")
        # 不存在的规则
        res3 = self.kb.tool_kb_get_rule("sigma/nope.yml")
        self.assertEqual(res3["items"], [])
        self.assertTrue(res3["warnings"])

    def test_get_uvid(self):
        res = self.kb.tool_kb_get_uvid(cve_id="CVE-2024-0001")
        item = res["items"][0]
        self.assertEqual(item["cve"], "CVE-2024-0001")
        self.assertLessEqual(len(item.get("security_summary", "")), 1500)
        self.assertEqual(item.get("license"), "mit")
        # fields 裁剪
        res2 = self.kb.tool_kb_get_uvid(cve_id="CVE-2024-0001", fields=["cve", "license"])
        self.assertEqual(set(res2["items"][0].keys()), {"cve", "license"})

    def test_search(self):
        res = self.kb.tool_kb_search("CVE-2024-0001", limit=5)
        sources = {it["source"] for it in res["items"]}
        self.assertTrue(sources, "应至少返回一条检索结果")
        for it in res["items"]:
            self.assertIn("source", it)
            self.assertIn("id", it)
            self.assertIn("summary", it)

    def test_kb_trim(self):
        big_items = [{"subject": "s" * 500, "predicate": "p", "object": "o" * 500}
                     for _ in range(20)]
        result = {
            "evidence_id": "x", "source": "security-kg", "query": {},
            "items": big_items, "truncated": False, "license": "unknown", "warnings": [],
        }
        kb = _Kb(INDEX_PATH)
        kb.kb_max_tokens = 5  # 极小预算，强制降级
        trimmed = kb._kb_trim(result)
        self.assertTrue(trimmed["truncated"])
        self.assertLessEqual(len(trimmed["items"]), 1)
        self.assertIn("suggested_limit", trimmed)


class TestDisabled(unittest.TestCase):
    def test_kb_disabled(self):
        args = Namespace(kb_index=INDEX_PATH, kb_disable=True,
                         kb_max_tokens=1200, kb_license_allowlist="")
        kb = _Kb.__new__(_Kb)
        kb._kb_init(args)
        self.assertTrue(kb.kb_disabled)
        self.assertFalse(kb.kb_available)
        res = kb.tool_kb_stats()
        self.assertEqual(res["items"], [])
        self.assertIn("kb_disabled", res["warnings"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
