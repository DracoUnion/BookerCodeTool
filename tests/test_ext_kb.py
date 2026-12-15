# -*- coding: utf-8 -*-
"""ext-kb 子命令测试（纯函数 + 假 LLM 集成）。

运行：python -m unittest tests.test_ext_kb -v  或  python tests/test_ext_kb.py
"""

import os
import json
import shutil
import tempfile
import unittest
from argparse import Namespace

from BookerCodeTool.ext_kb import (
    chunk_markdown, extract_code_blocks,
    find_code_blocks, ExtKbOrchestrator, SCHEMA_VERSION,
)
from BookerCodeTool.ext_kb_models import (
    KbDocument, KbSource, KbExtractor, KbEntities, KbRelation,
    KbCodeBlock, KbCodeBlockExt, KbChunkExtraction,
)
from BookerCodeTool.openai import OpenAIClient

FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures', 'docs')
APACHE = os.path.join(FIXTURES, 'apache.md')

# 保存真实的单发 LLM 调用，供测试后还原
_REAL_CALL_LLM = OpenAIClient.call_llm


def make_args(**ov):
    base = dict(
        paths=[APACHE], out_dir=None, no_recursive=False, force=False,
        dry_run=False, strict=False, max_chars=6000, overlap=200,
        max_workers=2, trust_level='internal', no_code_content=False,
        fail_fast=False, debug=False, model='fake-model',
        retry=1, temp=0, top_p=None, frequency_penalty=None,
        presence_penalty=None, max_tokens=None, extra_body=None,
        key='sk-test', host='http://127.0.0.1:1', user_agent='test',
        no_stream=False, read_timeout=120, conn_timeout=60,
        repetition_regex='', no_think=False,
    )
    base.update(ov)
    return Namespace(**base)


# 固定 LLM 抽取结果
FIXED_EXTRACTION = {
    "summary": "Apache HTTP Server 整数溢出漏洞，影响 < 2.4.49，可远程代码执行。",
    "entities": {
        "cve": ["CVE-2021-41773"], "cwe": ["CWE-190"],
        "product": ["Apache HTTP Server"], "version_range": ["<2.4.49"],
        "tool": ["curl", "burp"],
    },
    "preconditions": ["目标运行 Apache HTTP Server < 2.4.49"],
    "impact": "远程代码执行",
    "detection": ["端口 80/443 版本指纹"],
    "mitigation": ["升级到 2.4.49 或更高版本"],
    "code_blocks": [],
    "relations": [
        {"source_type": "cve", "source_id": "CVE-2021-41773", "type": "AFFECTS",
         "target_type": "product", "target_id": "Apache HTTP Server",
         "confidence": 0.9},
    ],
    "confidence": 0.9, "missing_fields": [], "sensitivity": "internal",
    "evidence_quote": "CVE-2021-41773 是一个整数溢出漏洞",
}


def _install_fake(payload=None, fail=False, calls=None):
    """patch OpenAIClient.call_llm，使单发调用返回固定 fenced JSON。"""
    if payload is None:
        payload = FIXED_EXTRACTION

    def fake(self, msgs, model_name, **kw):
        if calls is not None:
            calls.append(model_name)
        if fail:
            return '```json\n{"entities": "oops"}\n```'
        return '```json\n' + json.dumps(payload, ensure_ascii=False) + '\n```'

    OpenAIClient.call_llm = fake


def _restore_fake():
    OpenAIClient.call_llm = _REAL_CALL_LLM


class TestChunking(unittest.TestCase):
    def setUp(self):
        self.text = open(APACHE, encoding='utf8').read()

    def test_heading_levels_and_lines(self):
        chunks = chunk_markdown(self.text, 10_000, 0)
        self.assertEqual(chunks[0]['heading_path'],
                         ['Apache HTTP Server 缓冲区溢出漏洞分析'])
        self.assertTrue(any(
            c['heading_path'] == ['Apache HTTP Server 缓冲区溢出漏洞分析',
                                  '漏洞描述', '前置条件']
            for c in chunks))
        for c in chunks:
            self.assertGreaterEqual(c['line_start'], 1)
            self.assertLessEqual(c['line_start'], c['line_end'])

    def test_code_block_not_split(self):
        small = chunk_markdown(self.text, 120, 0)
        cb = extract_code_blocks(self.text)
        self.assertEqual(len(cb), 1)
        cs, ce = cb[0]['start'], cb[0]['end']
        holder = [c for c in small if c['line_start'] <= cs and ce <= c['line_end']]
        self.assertEqual(len(holder), 1, '代码块应完整落在单个 chunk 内')

    def test_secondary_split_with_overlap(self):
        lines = ['# T', ''] + ['para line %d' % i for i in range(200)]
        text = '\n'.join(lines)
        chunks = chunk_markdown(text, 500, 50)
        self.assertGreater(len(chunks), 1)
        for a, b in zip(chunks, chunks[1:]):
            self.assertLessEqual(a['line_end'], b['line_start'] + 3)


class TestSchema(unittest.TestCase):
    def test_minimal_doc_serializable(self):
        doc = KbDocument(
            doc_id='x',
            source=KbSource(path='a.md', content_hash='sha256:0',
                            size=1, mtime=0.0),
            extractor=KbExtractor(version='1', model='m',
                                  prompt_version='p', generated_at='t'),
            title='T',
        )
        self.assertEqual(doc.schema_version, SCHEMA_VERSION)
        self.assertIsInstance(doc.entities, KbEntities)
        self.assertEqual(doc.chunks, [])
        json.dumps(doc.model_dump())  # 可 JSON 序列化

    def test_relation_defaults(self):
        r = KbRelation(source_type='cve', source_id='C', type='AFFECTS',
                       target_type='product', target_id='P')
        self.assertEqual(r.chunk_id, '')
        self.assertEqual(r.confidence, 0.0)


class TestCodeBlockMatch(unittest.TestCase):
    def test_backfill_and_mismatch(self):
        orch = ExtKbOrchestrator(make_args())
        text = open(APACHE, encoding='utf8').read()
        code_objs = [
            KbCodeBlock(
                code_id='d:code:%d' % (i + 1), language=cb['language'],
                line_start=cb['start'], line_end=cb['end'],
                content_hash=cb['content_hash'], content=cb['content'],
                chunk_id='d:1-99')
            for i, cb in enumerate(find_code_blocks(text.split('\n')))
        ]
        ch = {'chunk_id': 'd:1-99', 'code_block_ids': ['d:code:1']}

        ext = KbChunkExtraction(code_blocks=[KbCodeBlockExt(
            language='python', purpose='复现脚本', entrypoint='main',
            dependencies=['requests'], line_start=code_objs[0].line_start,
            line_end=code_objs[0].line_end, sensitivity='restricted')])
        warnings = []
        orch._backfill_code_blocks(ext, code_objs, ch, warnings)
        self.assertEqual(code_objs[0].purpose, '复现脚本')
        self.assertEqual(code_objs[0].sensitivity, 'restricted')
        self.assertEqual(code_objs[0].entrypoint, 'main')
        self.assertEqual(warnings, [])

        ext2 = KbChunkExtraction(code_blocks=[
            KbCodeBlockExt(line_start=5000, line_end=5001)])
        orch._backfill_code_blocks(ext2, code_objs, ch, warnings)
        self.assertTrue(any(w.code == 'code_block_range_mismatch'
                            for w in warnings), warnings)


class TestOutputPath(unittest.TestCase):
    def _orch(self, **ov):
        return ExtKbOrchestrator(make_args(**ov))

    def test_single_file_default(self):
        pr = self._orch().discover_files()
        self.assertEqual(pr[0]['out'], APACHE[:-3] + '.kb.json')
        self.assertEqual(pr[0]['doc_id'], 'apache')

    def test_out_dir_single(self):
        d = tempfile.mkdtemp()
        try:
            pr = self._orch(out_dir=d).discover_files()
            self.assertTrue(pr[0]['out'].startswith(os.path.abspath(d)))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_dir_recursive(self):
        ids = {p['doc_id'] for p in self._orch(paths=[FIXTURES]).discover_files()}
        self.assertIn('apache', ids)
        self.assertIn('sub/other', ids)

    def test_no_recursive(self):
        ids = {p['doc_id'] for p in
               self._orch(paths=[FIXTURES], no_recursive=True).discover_files()}
        self.assertIn('apache', ids)
        self.assertNotIn('sub/other', ids)

    def test_out_dir_preserves_structure(self):
        d = tempfile.mkdtemp()
        try:
            orch = self._orch(paths=[FIXTURES], out_dir=d)
            prs = orch.discover_files()
            sub_out = [p['out'] for p in prs if p['doc_id'] == 'sub/other'][0]
            self.assertTrue(sub_out.startswith(os.path.abspath(d)))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.md = os.path.join(self.out, 'src.md')
        self.md2 = os.path.join(self.out, 'src2.md')
        shutil.copy(APACHE, self.md)
        shutil.copy(os.path.join(FIXTURES, 'sub', 'other.md'), self.md2)
        self.md_orig = open(self.md, encoding='utf8').read()
        self._calls = []

    def tearDown(self):
        _restore_fake()
        shutil.rmtree(self.out, ignore_errors=True)

    def _run(self, **ov):
        args = make_args(paths=[self.out], out_dir=self.out, **ov)
        _install_fake(calls=self._calls)
        return ExtKbOrchestrator(args).run()

    def test_produces_valid_kb_json(self):
        code = self._run(force=True)
        self.assertEqual(code, 0)
        kb = os.path.join(self.out, 'src.kb.json')
        self.assertTrue(os.path.isfile(kb))
        doc = KbDocument.model_validate(json.load(open(kb, encoding='utf8')))
        self.assertEqual(doc.schema_version, SCHEMA_VERSION)
        self.assertEqual(doc.title, 'Apache HTTP Server 缓冲区溢出漏洞分析')
        self.assertGreaterEqual(doc.stats.chunks, 1)
        self.assertEqual(doc.stats.code_blocks, 1)
        self.assertEqual(open(self.md, encoding='utf8').read(), self.md_orig)

    def test_second_run_all_skip(self):
        self._run(force=True)
        self._calls.clear()
        code = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(self._calls, [], '第二次应命中缓存、不调 LLM')

    def test_delete_one_rerun_only_that(self):
        self._run(force=True)
        # 记录两个文件的 chunk 数
        expected = len(chunk_markdown(open(self.md, encoding='utf8').read(),
                                     6000, 200))
        src2_kb = os.path.join(self.out, 'src2.kb.json')
        src2_mtime_before = os.path.getmtime(src2_kb)
        # 删除其中一个输出
        os.remove(os.path.join(self.out, 'src.kb.json'))
        self._calls.clear()
        self._run()
        # 只重跑被删除的 src.md：LLM 调用次数 == src 的 chunk 数，且 src2 未被改写
        self.assertEqual(len(self._calls), expected, '只重跑被删文件')
        self.assertEqual(os.path.getmtime(src2_kb), src2_mtime_before,
                         '另一个文件命中缓存未被重跑')

    def test_dry_run_no_llm(self):
        self._calls.clear()
        code = self._run(dry_run=True)
        self.assertEqual(code, 0)
        self.assertEqual(self._calls, [], 'dry-run 不应调用 LLM')
        self.assertFalse(os.path.exists(os.path.join(self.out, 'src.kb.json')))

    def test_strict_parse_failure_nonzero(self):
        _install_fake(fail=True, calls=self._calls)
        args = make_args(paths=[self.md], out_dir=self.out,
                         strict=True, force=True, retry=1)
        with self.assertRaises(SystemExit) as cm:
            ExtKbOrchestrator(args).run()
        self.assertEqual(cm.exception.code, 1)

    def test_no_code_content(self):
        self._run(force=True, no_code_content=True)
        kb = os.path.join(self.out, 'src.kb.json')
        doc = KbDocument.model_validate(json.load(open(kb, encoding='utf8')))
        for c in doc.code_blocks:
            self.assertIsNone(c.content, 'no-code-content 下不存正文')
            self.assertTrue(c.content_hash.startswith('sha256:'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
