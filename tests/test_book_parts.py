# -*- coding: utf-8 -*-
"""book 子命令 part 拆小测试：fix_parts 需对超长 part 递归拆到 ≤ part_limit。

运行：python -m unittest tests.test_book_parts -v  或  python tests/test_book_parts.py
"""

import math
import shutil
import tempfile
import unittest
from argparse import Namespace

from BookerCodeTool.book_agent import BookAgent
from BookerCodeTool.book_models import PartClusResult


def make_args(part_limit=150):
    return Namespace(
        dir='d:/src/loopx',
        model='fake-model',
        part_limit=part_limit,
        check=3,
        code_limit=35_000,
        code_overlap=500,
        chapter_limit=20,
        retry=1,
        temp=0,
        top_p=None,
        frequency_penalty=None,
        presence_penalty=None,
        max_tokens=None,
        extra_body=None,
        repetition_regex='',
        no_think=False,
    )


class TestFixPartsSplit(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.agent = BookAgent(make_args())
        # 把文件缓存重定向到临时目录，避免污染真实 asset 目录
        self.agent.asset_dir = self.tmp

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_splitter(self, fnames):
        """确定性替代 cluster_parts：按 limit 顺序切片，不经过 LLM。"""
        limit = self.agent.args.part_limit
        return [
            PartClusResult(no=k + 1, title='c%d' % k,
                           files=fnames[k * limit:(k + 1) * limit])
            for k in range(math.ceil(len(fnames) / limit))
        ]

    def test_fix_parts_caps_oversized_part(self):
        files = ['f%d' % i for i in range(300)]   # 单段 300 > limit 150
        # 让 fix 的 LLM 调用返回一个超长段；再用确定性切分替代递归的 cluster_parts
        self.agent.llm.ask_chatgpt_retry = (
            lambda ques, model, args, parse_output=None, **kw:
            [PartClusResult(no=1, title='big', files=list(files))])
        self.agent.cluster_parts = self._fake_splitter

        out = self.agent.fix_parts(files, [], 'problem')

        sizes = [len(p.files) for p in out]
        self.assertTrue(all(s <= self.agent.args.part_limit for s in sizes),
                        '仍有超长 part: %s' % sizes)
        # 真实文件多重集保持不变（不丢不重）
        self.assertEqual(sorted(f for p in out for f in p.files), sorted(files))
        # 序号重排为 1..N
        self.assertEqual([p.no for p in out], list(range(1, len(out) + 1)))

    def test_fix_parts_keeps_small_part(self):
        files = ['g%d' % i for i in range(100)]    # 单段 100 ≤ limit 150
        self.agent.llm.ask_chatgpt_retry = (
            lambda ques, model, args, parse_output=None, **kw:
            [PartClusResult(no=1, title='small', files=list(files))])
        self.agent.cluster_parts = self._fake_splitter

        out = self.agent.fix_parts(files, [], 'problem')

        self.assertEqual(len(out), 1)
        self.assertEqual(len(out[0].files), 100)


if __name__ == '__main__':
    unittest.main(verbosity=2)
