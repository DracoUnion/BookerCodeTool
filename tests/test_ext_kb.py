# -*- coding: utf-8 -*-
"""ext-kb 子命令（schema 2.0）测试：纯函数 + 条目/代码块/派生 + 假 LLM 集成。

运行：python -m unittest tests.test_ext_kb -v  或  python tests/test_ext_kb.py
"""

import os
import re
import json
import shutil
import tempfile
import unittest
from argparse import Namespace

from BookerCodeTool.ext_kb import (
    chunk_markdown, extract_code_blocks, find_code_blocks,
    ExtKbOrchestrator, SCHEMA_VERSION,
)
from BookerCodeTool.ext_kb_models import (
    KbDocument, KbSource, KbExtractor, KbEntities, KbRelation,
    KbCodeBlock, KbCodeBlockExt, KbChunk, KbChunkExtraction, KbEntryDraft,
)
from BookerCodeTool.openai import OpenAIClient

FIX = os.path.join(os.path.dirname(__file__), 'fixtures', 'docs')
NORMAL_CVE = os.path.join(FIX, 'normal_cve.md')
LEGACY = os.path.join(FIX, 'legacy_no_cve.md')
VBS_BAT = os.path.join(FIX, 'vbs_bat_persistence.md')
ALIAS = os.path.join(FIX, 'alias_overlap.md')

_REAL_CALL_LLM = OpenAIClient.call_llm


def make_args(**ov):
    base = dict(
        paths=[NORMAL_CVE], out_dir=None, no_recursive=False, force=True,
        dry_run=False, strict=False, max_chars=6000, overlap=200,
        max_workers=2, trust_level='internal', no_code_content=False,
        fail_fast=False, debug=False, model='fake-model',
        retry=1, temp=0, top_p=None, frequency_penalty=None,
        presence_penalty=None, max_tokens=None, extra_body=None,
        key='sk-test', host='http://127.0.0.1:1', user_agent='test',
        no_stream=False, read_timeout=120, conn_timeout=60,
        repetition_regex='', no_think=False,
        gen_translations=False, translation_targets='powershell,python',
        max_translations_per_file=20,
    )
    base.update(ov)
    return Namespace(**base)


# ── 每个 fixture 的“LLM 会返回什么”（条目 + 关系 + 代码块三轨元数据）──
SPECS = {
    'normal_cve': {
        'summary': 'Apache HTTP Server 整数溢出漏洞。',
        'entries': [{
            'canonical_name': 'Apache HTTP Server 整数溢出',
            'cve': ['CVE-2021-41773'], 'cwe': ['CWE-190'], 'entry_type': 'vuln',
            'affected_products': ['Apache HTTP Server'], 'version_range': ['<2.4.49'],
            'attack_surface': ['HTTP/HTTPS'], 'platform': ['Linux'],
            'prerequisites': ['< 2.4.49'], 'effects': ['远程代码执行'],
            'fingerprints': ['80/443 banner'], 'confidence': 0.9,
        }],
        'relations': [
            {'source_type': 'entry', 'source_id': 'Apache HTTP Server 整数溢出',
             'type': 'AFFECTS', 'target_type': 'product',
             'target_id': 'Apache HTTP Server', 'confidence': 0.9},
            {'source_type': 'cve', 'source_id': 'CVE-2021-41773', 'type': 'HAS_CVE',
             'target_type': 'entry', 'target_id': 'Apache HTTP Server 整数溢出',
             'confidence': 0.9},
        ],
        'code': {'python': dict(
            purpose='复现脚本', semantic_summary='发送超大 payload 触发溢出',
            actions=['network_connect'], targets=['http://target/'],
            runtime_deps=['python'], portability='needs_runtime',
            translation_candidates=[], entry_ref='Apache HTTP Server 整数溢出',
            sensitivity='restricted')},
    },
    'legacy_no_cve': {
        'summary': '古早 FTP Server X 认证绕过（无 CVE）。',
        'entries': [{
            'canonical_name': 'FTP Server X 认证绕过', 'cve': [], 'entry_type': 'vuln',
            'affected_products': ['FTP Server X'], 'version_range': ['<=3.2'],
            'attack_surface': ['21 端口'], 'platform': ['Solaris', 'AIX'],
            'effects': ['未授权访问'], 'confidence': 0.7,
            'missing_fields': ['cve'],
        }],
        'relations': [
            {'source_type': 'entry', 'source_id': 'FTP Server X 认证绕过',
             'type': 'AFFECTS', 'target_type': 'product', 'target_id': 'FTP Server X',
             'confidence': 0.7},
        ],
        'code': {'sh': dict(
            purpose='手工构造控制通道', semantic_summary='telnet 到 21 端口跳过认证',
            actions=['network_connect'], targets=['target:21'], runtime_deps=['telnet'],
            portability='legacy_only', translation_candidates=['bash'],
            entry_ref='FTP Server X 认证绕过')},
    },
    'vbs_bat_persistence': {
        'summary': '古早 VBS/BAT 驻留手法。',
        'entries': [{
            'canonical_name': 'VBS 持久化驻留', 'cve': [], 'entry_type': 'technique',
            'attack_surface': ['wscript/cscript'], 'platform': ['Windows XP'],
            'effects': ['驻留'], 'confidence': 0.6, 'missing_fields': ['cve'],
        }],
        'relations': [
            {'source_type': 'entry', 'source_id': 'VBS 持久化驻留', 'type': 'USES',
             'target_type': 'tool', 'target_id': 'wscript', 'confidence': 0.6},
        ],
        'code': {
            'vbs': dict(purpose='创建计划任务驻留',
                        semantic_summary='用 wscript 调 schtasks 创建每日任务',
                        actions=['scheduled_task', 'process_spawn'],
                        targets=['C:\\temp\\x.exe'], runtime_deps=['wscript', 'cscript'],
                        portability='legacy_only', translation_candidates=['powershell'],
                        entry_ref='VBS 持久化驻留'),
            'bat': dict(purpose='批处理触发器', semantic_summary='cmd 调用 VBS 后自删',
                        actions=['process_spawn', 'file_write'],
                        targets=['C:\\temp\\persist.vbs'], runtime_deps=['cmd.exe'],
                        portability='legacy_only', translation_candidates=['powershell'],
                        entry_ref='VBS 持久化驻留'),
        },
    },
    'alias_overlap': {
        'summary': '两个名称重叠、CVE 不同的条目。',
        'entries': [
            {'canonical_name': 'Apache 反序列化 RCE', 'cve': ['CVE-2021-0001'],
             'entry_type': 'vuln', 'affected_products': ['Apache HTTP Server'],
             'attack_surface': ['HTTP 反序列化接口'], 'effects': ['远程代码执行'],
             'confidence': 0.8},
            {'canonical_name': 'Apache 反序列化 RCE', 'cve': ['CVE-2021-0002'],
             'entry_type': 'vuln', 'affected_products': ['Apache Tomcat'],
             'attack_surface': ['8080 端口'], 'effects': ['远程代码执行'],
             'confidence': 0.8},
        ],
        'relations': [],
        'code': {},
    },
    'other': {
        'summary': 'Product X 概览。',
        'entries': [{
            'canonical_name': 'Product X 漏洞', 'cve': ['CVE-2020-1472'],
            'entry_type': 'vuln', 'affected_products': ['Product X'],
            'confidence': 0.8, 'missing_fields': ['attack_surface'],
        }],
        'relations': [],
        'code': {'bash': dict(purpose='端口扫描', semantic_summary='nmap 扫描',
                              actions=['network_connect'], runtime_deps=['nmap'],
                              portability='native', translation_candidates=[],
                              entry_ref='Product X 漏洞')},
    },
}


def _fake_payload(source_uri, line_start, line_end):
    stem = os.path.splitext(os.path.basename(source_uri))[0]
    spec = SPECS.get(stem, {})
    lines = open(source_uri, encoding='utf8').read().split('\n')
    cbs = find_code_blocks(lines)
    in_range = [c for c in cbs if c['start'] >= line_start and c['end'] <= line_end]
    code_meta = spec.get('code', {})
    code_blocks = []
    for c in in_range:
        meta = code_meta.get(c['language'].lower(), {})
        code_blocks.append({
            'language': c['language'],
            'purpose': meta.get('purpose', ''),
            'semantic_summary': meta.get('semantic_summary', ''),
            'actions': meta.get('actions', []),
            'targets': meta.get('targets', []),
            'os_platform': meta.get('os_platform', []),
            'runtime_deps': meta.get('runtime_deps', []),
            'entrypoint': meta.get('entrypoint'),
            'dependencies': meta.get('dependencies', []),
            'line_start': c['start'], 'line_end': c['end'],
            'executable_as_is': meta.get('executable_as_is'),
            'portability': meta.get('portability', 'unknown'),
            'portability_notes': meta.get('portability_notes', []),
            'translation_candidates': meta.get('translation_candidates', []),
            'entry_ref': meta.get('entry_ref'),
            'sensitivity': meta.get('sensitivity', 'internal'),
        })
    entries = []
    for e in spec.get('entries', []):
        e = dict(e)
        if not e.get('code_block_refs'):
            e['code_block_refs'] = [
                {'line_start': c['start'], 'line_end': c['end'],
                 'purpose': code_meta.get(c['language'].lower(), {}).get('purpose', '')}
                for c in in_range
            ]
        entries.append(e)
    return {
        'summary': spec.get('summary', ''),
        'entries': entries,
        'relations': spec.get('relations', []),
        'code_blocks': code_blocks,
        'confidence': 0.9, 'missing_fields': [],
        'sensitivity': 'internal', 'evidence_quote': '（摘录）',
    }


def _install_fake(calls=None, fail=False):
    def fake(self, msgs, model_name, **kw):
        s = msgs if isinstance(msgs, str) else msgs[-1].get('content', '')
        if calls is not None:
            calls.append(model_name)
        if fail:
            return '```json\n{"entries": "oops"}\n```'
        # 派生代码调用（无 source_uri）
        if 'source_uri' not in s:
            payload = {
                'content': "Write-Host 'persistence'\n",
                'semantics_preserved': ['创建任务'],
                'semantics_dropped': ['自删除'],
                'risk_notes': ['PowerShell 可能受约束模式限制'],
                'confidence': 0.8,
            }
            return '```json\n' + json.dumps(payload, ensure_ascii=False) + '\n```'
        src = re.search(r'source_uri:\s*(\S+)', s).group(1)
        ls = int(re.search(r'line_start:\s*(\d+)', s).group(1))
        le = int(re.search(r'line_end:\s*(\d+)', s).group(1))
        return '```json\n' + json.dumps(_fake_payload(src, ls, le), ensure_ascii=False) + '\n```'

    OpenAIClient.call_llm = fake


def _restore_fake():
    OpenAIClient.call_llm = _REAL_CALL_LLM


def _process(md, **ov):
    """用假 LLM 处理单个 md，返回 KbDocument（输出写临时目录）。"""
    out = tempfile.mkdtemp()
    try:
        _install_fake(calls=ov.pop('_calls', None))
        args = make_args(paths=[md], out_dir=out, **ov)
        ExtKbOrchestrator(args).run()
        stem = os.path.splitext(os.path.basename(md))[0]
        doc = KbDocument.model_validate(
            json.load(open(os.path.join(out, stem + '.kb.json'), encoding='utf8')))
        return doc
    finally:
        _restore_fake()
        shutil.rmtree(out, ignore_errors=True)


class TestChunking(unittest.TestCase):
    def setUp(self):
        self.text = open(NORMAL_CVE, encoding='utf8').read()

    def test_heading_levels_and_lines(self):
        chunks = chunk_markdown(self.text, 10_000, 0)
        self.assertEqual(chunks[0]['heading_path'],
                         ['Apache HTTP Server 缓冲区溢出漏洞分析'])
        self.assertTrue(any(
            c['heading_path'] == ['Apache HTTP Server 缓冲区溢出漏洞分析',
                                  '漏洞描述', '前置条件'] for c in chunks))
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
        chunks = chunk_markdown('\n'.join(lines), 500, 50)
        self.assertGreater(len(chunks), 1)
        for a, b in zip(chunks, chunks[1:]):
            self.assertLessEqual(a['line_end'], b['line_start'] + 3)


class TestSchema(unittest.TestCase):
    def test_doc_fields_v2(self):
        self.assertEqual(KbDocument.model_fields['schema_version'].default, '2.0')
        self.assertEqual(SCHEMA_VERSION, '2.0')
        self.assertIn('entries', KbDocument.model_fields)
        self.assertIn('derived_code', KbDocument.model_fields)
        self.assertNotIn('entities', KbDocument.model_fields)
        self.assertIn('entry_ids', KbChunk.model_fields)
        self.assertIn('relation_ids', KbChunk.model_fields)

    def test_relation_has_relation_id(self):
        r = KbRelation(source_type='entry', source_id='E', type='AFFECTS',
                       target_type='product', target_id='P')
        self.assertEqual(r.relation_id, '')
        self.assertEqual(r.chunk_id, '')


class TestEntryId(unittest.TestCase):
    def _orch(self):
        return ExtKbOrchestrator(make_args())

    def _assign(self, draft, thash='hashhash', used=None):
        o = self._orch()
        entries = o._merge_entries([{'draft': draft, 'chunk_id': 'c1', 'text_hash': thash}])
        return entries[0].entry_id

    def test_path_with_cve(self):
        d = KbEntryDraft(canonical_name='X', cve=['CVE-2021-1234'])
        self.assertEqual(self._assign(d), 'cve:CVE-2021-1234')

    def test_path_no_cve_name_surface(self):
        d = KbEntryDraft(canonical_name='FTP 绕过', affected_products=['FTP Server X'],
                         attack_surface=['21 端口'])
        eid = self._assign(d)
        self.assertTrue(eid.startswith('ftp') or 'ftp' in eid, eid)
        # 两次运行一致（确定性）
        self.assertEqual(eid, self._assign(d, 'otherth'))

    def test_path_no_name(self):
        d = KbEntryDraft()  # 全空
        eid = self._assign(d, thash='deadbeefcafe')
        self.assertIn('deadbeef', eid, eid)


class TestNoCveKept(unittest.TestCase):
    def test_no_cve_entry_survives_with_missing_field(self):
        doc = _process(LEGACY)
        self.assertEqual(doc.stats.entries, 1)
        e = doc.entries[0]
        self.assertEqual(e.cve, [])
        self.assertIn('cve', e.missing_fields, e.missing_fields)
        self.assertEqual(doc.stats.entries_without_cve, 1)
        # entry_id 稳定：再跑一次仍一致
        doc2 = _process(LEGACY)
        self.assertEqual(doc.entries[0].entry_id, doc2.entries[0].entry_id)


class TestAliasOverlap(unittest.TestCase):
    def test_overlap_not_merged_and_alias_relation(self):
        doc = _process(ALIAS)
        self.assertEqual(doc.stats.entries, 2, '不同 CVE 不应强行合并')
        alias_types = {'ALIAS_OF', 'POSSIBLY_SAME'}
        self.assertGreaterEqual(doc.stats.alias_relations, 1)
        ar = [r for r in doc.relations if r.type in alias_types]
        self.assertTrue(ar, '应生成 ALIAS_OF / POSSIBLY_SAME 关系')
        self.assertTrue(ar[0].source_id != ar[0].target_id)


class TestCodeThreeTrack(unittest.TestCase):
    def test_content_unchanged_and_portability(self):
        doc = _process(VBS_BAT)
        # 原文轨：content 未被改写
        src_lines = open(VBS_BAT, encoding='utf8').read().split('\n')
        for cb in doc.code_blocks:
            # 正文 = 开/闭栅栏之间的行（不含栅栏本身）：1-based [line_start, line_end) -> 0-based slice
            expected = '\n'.join(src_lines[cb.line_start:cb.line_end - 1])
            self.assertEqual(cb.content, expected, '原文 content 不得改写')
        vbs = [c for c in doc.code_blocks if c.language.lower() == 'vbs'][0]
        self.assertNotEqual(vbs.portability, 'native', 'VBS 不应标记为 native')
        self.assertTrue(vbs.translation_candidates, '应含可翻译语言')
        self.assertIn('wscript', vbs.runtime_deps)
        self.assertEqual(vbs.entry_id, doc.entries[0].entry_id, 'entry_ref 应回填 entry_id')
        # 默认不生成派生代码
        self.assertEqual(doc.derived_code, [])
        self.assertEqual(doc.stats.code_blocks_legacy, 2)

    def test_gen_translations_unreviewed(self):
        doc = _process(VBS_BAT, gen_translations=True)
        self.assertGreaterEqual(doc.stats.derived_code_count, 1)
        for d in doc.derived_code:
            self.assertEqual(d.review_status, 'unreviewed')
            self.assertTrue(d.content_hash.startswith('sha256:'))
            self.assertIn(d.target_language, 'powershell python'.split())


class TestRelations(unittest.TestCase):
    def test_entry_endpoint_backfilled_and_id(self):
        doc = _process(NORMAL_CVE)
        entry_ids = {e.entry_id for e in doc.entries}
        self.assertTrue(doc.relations, '应保留合法关系')
        for r in doc.relations:
            if r.source_type == 'entry':
                self.assertIn(r.source_id, entry_ids, f'entry 端点未回填为 entry_id：{r}')
            if r.target_type == 'entry':
                self.assertIn(r.target_id, entry_ids, f'entry 端点未回填为 entry_id：{r}')
            self.assertTrue(r.relation_id, 'relation_id 应生成')


class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        for name in ('normal_cve', 'legacy_no_cve'):
            shutil.copy(os.path.join(FIX, name + '.md'), os.path.join(self.out, name + '.md'))
        self._calls = []

    def tearDown(self):
        _restore_fake()
        shutil.rmtree(self.out, ignore_errors=True)

    def _run(self, **ov):
        args = make_args(paths=[self.out], out_dir=self.out, **ov)
        _install_fake(calls=self._calls)
        return ExtKbOrchestrator(args).run()

    def test_produces_valid_kb_json(self):
        self.assertEqual(self._run(force=True), 0)
        for name in ('normal_cve', 'legacy_no_cve'):
            doc = KbDocument.model_validate(
                json.load(open(os.path.join(self.out, name + '.kb.json'), encoding='utf8')))
            self.assertEqual(doc.schema_version, '2.0')
            self.assertGreaterEqual(doc.stats.entries, 1)
            self.assertIn('derived_code', json.loads(open(
                os.path.join(self.out, name + '.kb.json'), encoding='utf8').read()))
        # 源 MD 未被修改
        self.assertEqual(open(os.path.join(self.out, 'normal_cve.md'), encoding='utf8').read(),
                         open(NORMAL_CVE, encoding='utf8').read())

    def test_second_run_all_skip(self):
        self._run(force=True)
        self._calls.clear()
        self.assertEqual(self._run(force=False), 0)
        self.assertEqual(self._calls, [], '第二次应命中缓存、不调 LLM')

    def test_delete_one_rerun_only_that(self):
        self._run(force=True)
        ncb = os.path.join(self.out, 'normal_cve.kb.json')
        expected = len(chunk_markdown(open(NORMAL_CVE, encoding='utf8').read(), 6000, 200))
        other = os.path.join(self.out, 'legacy_no_cve.kb.json')
        other_mtime = os.path.getmtime(other)
        os.remove(ncb)
        self._calls.clear()
        self._run(force=False)
        self.assertEqual(len(self._calls), expected, '只重跑被删文件')
        self.assertEqual(os.path.getmtime(other), other_mtime, '另一文件命中缓存')

    def test_dry_run_no_llm(self):
        self._calls.clear()
        self.assertEqual(self._run(dry_run=True), 0)
        self.assertEqual(self._calls, [], 'dry-run 不应调用 LLM')
        self.assertFalse(os.path.exists(os.path.join(self.out, 'normal_cve.kb.json')))

    def test_strict_parse_failure_nonzero(self):
        _install_fake(fail=True, calls=self._calls)
        args = make_args(paths=[NORMAL_CVE], out_dir=self.out,
                         strict=True, force=True, retry=1)
        with self.assertRaises(SystemExit) as cm:
            ExtKbOrchestrator(args).run()
        self.assertEqual(cm.exception.code, 1)

    def test_no_code_content(self):
        self._run(force=True, no_code_content=True)
        doc = KbDocument.model_validate(
            json.load(open(os.path.join(self.out, 'normal_cve.kb.json'), encoding='utf8')))
        for c in doc.code_blocks:
            self.assertIsNone(c.content, 'no-code-content 下不存正文')
            self.assertTrue(c.content_hash.startswith('sha256:'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
