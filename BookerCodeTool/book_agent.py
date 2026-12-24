import os

from os import path

import yaml

import json_repair

import json

import logging

import functools

from concurrent.futures import ThreadPoolExecutor, as_completed, Future

from threading import Lock

from typing import List

from pydantic import parse_obj_as

from tqdm import tqdm

from .util import (
    extname,
    ext_code_block,
    ext_cont_block,
    render_prompt,
    gen_objs_md5,
    read_yaml_model,
    write_yaml_model,
    read_text,
    write_text,
)

from .openai import logger as oai_logger

from .openai import OpenAIClient

from .book_pmt import *

from .book_models import *


def expand_stars(ptns, files):
    res = []
    for p in ptns:
        if p.endswith('**'):
            res += [f for f in files if f.startswith(p[:-2])]
        elif p.endswith('*'):
            res += [f for f in files if f.startswith(p[:-1])]
        else:
            res.append(p)
    return res

class BookAgent:
    """封装所有 LLM 调用，每个方法对应一个独立的 prompt 调用。"""

    def __init__(self, args):
        self.model = args.oai_model
        self.args = args
        self.pj_dir = path.abspath(args.dir) + '_book'
        self.asset_dir = path.join(self.pj_dir, 'asset')
        self.llm = OpenAIClient.from_args(self.args)

    def fix_parts(
        self, files: List[str],
        parts: List[PartClusResult], problem: str
    ) -> List[PartClusResult]:
        cache_fname = path.join(
            self.asset_dir,
            'part_fix_' + gen_objs_md5(parts, files, problem) + '.yaml'
        )
        r = read_yaml_model(cache_fname, List[PartClusResult])
        if r: return r
        ques = render_prompt(
            PT_FIX_PMT,
            files='\n'.join(files),
            problem=problem,
            parts=self._json_dump(parts),
        )
        parse_output = lambda s: parse_obj_as(
            List[PartClusResult],
            json_repair.loads(ext_code_block(s))
        )
        parts =  self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        for pt in parts:
            pt.files = expand_stars(pt.files, files)
        # 拆小超长部分：递归再聚类到 ≤ part_limit（与 cluster_parts 保持一致）
        new_parts: List[PartClusResult] = []
        for pt in parts:
            if len(pt.files) > self.args.part_limit:
                new_parts += self.cluster_parts(pt.files)
            else:
                new_parts.append(pt)
        parts = new_parts
        for i, pt in enumerate(parts):
            pt.no = i + 1
        write_yaml_model(cache_fname, parts)
        return parts

    def cluster_parts(self, files: List[str]) -> List[PartClusResult]:
        cache_fname = path.join(
            self.asset_dir,
            'part_' + gen_objs_md5(files) + '.yaml'
        )
        r = read_yaml_model(cache_fname, List[PartClusResult])
        if r: return r
        ques = render_prompt(
            PT_CLUS_PMT, 
            files='\n'.join(files),
            limit=str(self.args.part_limit),
        )
        parse_output = lambda s: parse_obj_as(
            List[PartClusResult],
            json_repair.loads(ext_code_block(s))
        )
        parts: List[PartClusResult] = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        # 移除空的部分
        parts = [pt for pt in parts if pt.files]
        for pt in parts:
            pt.files = expand_stars(pt.files, files)
        # 检查每个部分是否超过大小
        new_parts: List[PartClusResult] = []
        for pt in parts:
            if len(pt.files) > self.args.part_limit:
                new_parts += self.cluster_parts(pt.files)
            else:
                new_parts.append(pt)
        parts = new_parts
        # 统一序号
        for i, pt in enumerate(parts):
            pt.no = i + 1
        write_yaml_model(cache_fname, parts)
        return parts

    def gen_code_desc(self, fname: str, code: str) -> List[ClsFuncExtResult]:
        """根据源码提取类、方法和全局函数描述。

        每个分块产出一个独立的 ClsFuncExtResult，不再将多个分块合并为一个大包。
        相邻分块之间对重复符号（类名/函数名+行号）做去重。
        调用方可根据返回列表下标构造虚拟文件名 {fname}#{chunk_idx}。
        """
        results: List[ClsFuncExtResult] = []

        def parse_output(s):
            data = json_repair.loads(ext_code_block(s))
            if isinstance(data, list):
                # LLM 偶尔把结果包成数组，或漏掉外层对象、只输出 classes/funcs 数组。
                # 统一归一化为单个 ClsFuncExtResult 结构再解析，避免 model_type 报错。
                items = [it for it in data if isinstance(it, dict)]
                first = items[0] if items else {}
                if any(k in first for k in ("classes", "funcs")):
                    # 元素是完整的分块对象（可能多个）：合并
                    descs, classes, funcs = [], [], []
                    for it in items:
                        d = it.get("desc")
                        if d:
                            descs.append(str(d))
                        classes.extend(it.get("classes") or [])
                        funcs.extend(it.get("funcs") or [])
                    data = {"desc": "\n".join(descs), "classes": classes, "funcs": funcs}
                elif "methods" in first:
                    # 只输出了 classes 数组
                    data = {"desc": "", "classes": items, "funcs": []}
                elif "code" in first or "line" in first:
                    # 只输出了 funcs 数组
                    data = {"desc": "", "classes": [], "funcs": items}
                else:
                    # 兜底：按 classes 数组处理
                    data = {"desc": "", "classes": items, "funcs": []}
            return parse_obj_as(ClsFuncExtResult, data)

        step = self.args.code_limit - self.args.code_overlap
        start_line = 1
        seen_symbols: set = set()
        chunk_idx = 0
        for i in range(0, len(code), step):
            chunk = code[i: i + self.args.code_limit]
            cache_fname = path.join(
                self.asset_dir,
                'code_desc_' + gen_objs_md5(fname, chunk) + '.yaml'
            )
            chunk_res = read_yaml_model(cache_fname, ClsFuncExtResult)
            if not chunk_res:
                ques = render_prompt(
                    CLS_FUNC_EXT_PMT,
                    fname=fname, code=chunk,
                    start_line=str(start_line)
                )
                chunk_res: ClsFuncExtResult = self.llm.ask_chatgpt_retry(
                    ques, self.model, self.args,
                    parse_output=parse_output,
                )
                write_yaml_model(cache_fname, chunk_res)

            # 相邻块去重：按符号名+行号去重，避免同一符号在多个块中重复出现
            deduped_classes = []
            for c in chunk_res.classes:
                key = (c.name,)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    deduped_classes.append(c)
            deduped_funcs = []
            for f in chunk_res.funcs:
                key = (f.name, f.line)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    deduped_funcs.append(f)
            chunk_res.classes = deduped_classes
            chunk_res.funcs = deduped_funcs

            results.append(chunk_res)
            start_line += chunk.count('\n')
            chunk_idx += 1
        return results

    def gen_outline(
        self, fnames: List[str], code_desc: List[CodeDescItemResult], readme: str,
    ) -> List[OutlineChapterResult]:
        """根据项目结构和源码描述生成书籍大纲。"""
        fnames_li = '\n'.join(fnames)
        cache_fname = path.join(
            self.asset_dir,
            'outline_' + gen_objs_md5(fnames, code_desc, readme) + '.yaml'
        )
        r = read_yaml_model(cache_fname, List[OutlineChapterResult])
        if r: return r
        ques = render_prompt(
            OUTLINE_PMT,
            struct=fnames_li,
            code_desc=self._json_dump(code_desc),
            readme=readme,
        )
        parse_output = lambda s: parse_obj_as(
            List[OutlineChapterResult],
            json_repair.loads(ext_code_block(s))
        )
        res: List[OutlineChapterResult] = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        for o in res:
            for n in o.nodes:
                n.src = expand_stars(n.src, fnames)
        write_yaml_model(cache_fname, res)
        return res

    def fix_outline(
        self, outline: List[OutlineChapterResult], fnames: List[str],
        code_desc: List[CodeDescItemResult], readme: str, problem: str,
    ) -> List[OutlineChapterResult]:
        """校验大纲未覆盖所有文件时，补充缺少的源码文件重写大纲。"""
        fnames_li = '\n'.join(fnames)
        cache_fname = path.join(
            self.asset_dir,
            'outline_fix_' + gen_objs_md5(outline, fnames, code_desc, readme, problem) + '.yaml'
        )
        r = read_yaml_model(cache_fname, List[OutlineChapterResult])
        if r: return r
        ques = render_prompt(
            OUTLINE_FIX_PMT,
            struct=fnames_li,
            code_desc=self._json_dump(code_desc),
            readme=readme,
            outline=self._json_dump(outline),
            problem=problem,
        )
        parse_output = lambda s: parse_obj_as(
            List[OutlineChapterResult],
            json_repair.loads(ext_code_block(s))
        )
        res: List[OutlineChapterResult] = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        for o in res:
            for n in o.nodes:
                n.src = expand_stars(n.src, fnames)
        write_yaml_model(cache_fname, res)
        return res

    def gen_src_anls_detail(
        self, idx: int, 
        outline_curr: OutlineChapterResult, 
        outline_prev: OutlineChapterResult, 
        outline_next: OutlineChapterResult, 
        code_desc: List[CodeDescItemResult],
    ) -> SrcAnlsDetailResult:
        """生成第 idx 章细纲的源码解析部分。"""
        cache_fname = path.join(
            self.asset_dir,
            'detail_src_' + gen_objs_md5(idx, outline_curr, code_desc) + '.yaml'
        )
        r = read_yaml_model(cache_fname, SrcAnlsDetailResult)
        if r: return r
        ques = render_prompt(
            SRC_ANLS_DETAIL_PMT,
            i=str(idx + 1),
            outline_curr=self._json_dump(outline_curr),
            outline_prev=self._json_dump(outline_prev),
            outline_next=self._json_dump(outline_next),
            code_desc=self._json_dump(code_desc),
        )
        parse_output = lambda s: SrcAnlsDetailResult(
            **json_repair.loads(ext_code_block(s))
        )
        res: SrcAnlsDetailResult = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        write_yaml_model(cache_fname, res)
        return res

    def gen_rest_detail(
        self, idx: int, 
        detail: Detail, 
        outline_curr: OutlineChapterResult, 
        outline_prev: OutlineChapterResult, 
        outline_next: OutlineChapterResult, 
        code_desc: List[CodeDescItemResult],
    ) -> RestDetailResult:
        """生成第 idx 章细纲的剩余部分（学习目标、类比、练习等）。"""
        cache_fname = path.join(
            self.asset_dir,
            'detail_rest_' + gen_objs_md5(idx, detail, outline_curr, code_desc) + '.yaml'
        )
        r = read_yaml_model(cache_fname, RestDetailResult)
        if r: return r
        ques = render_prompt(
            REST_DETAIL_PMT,
            detail=detail.json(),
            outline_curr=self._json_dump(outline_curr),
            outline_prev=self._json_dump(outline_prev),
            outline_next=self._json_dump(outline_next),
            i=str(idx + 1),
            code_desc=self._json_dump(code_desc),
        )
        parse_output = lambda s: RestDetailResult(
            **json_repair.loads(ext_code_block(s))
        )
        res = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        write_yaml_model(cache_fname, res)
        return res

    def fix_detail(
        self, idx: int, detail: Detail, 
        outline_curr: OutlineChapterResult, 
        outline_prev: OutlineChapterResult, 
        outline_next: OutlineChapterResult, 
        code_desc: List[CodeDescItemResult], 
        problem: str,
    ) -> Detail:
        """校验细纲未覆盖所有函数时，补充缺少的函数重写细纲。"""
        cache_fname = path.join(
            self.asset_dir,
            'detail_fix_' + gen_objs_md5(idx, detail, outline_curr, code_desc, problem) + '.yaml'
        )
        r = read_yaml_model(cache_fname, Detail)
        if r: return r
        ques = render_prompt(
            DETAIL_FIX_PMT,
            i=str(idx + 1),
            outline_curr=self._json_dump(outline_curr),
            outline_prev=self._json_dump(outline_prev),
            outline_next=self._json_dump(outline_next),
            detail=detail.json(),
            code_desc=self._json_dump(code_desc),
            problem=problem,
        )
        parse_output = lambda s: Detail(
            **json_repair.loads(ext_code_block(s))
        )
        res = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
        write_yaml_model(cache_fname, res)
        return res

    def gen_body(
        self, idx: int, 
        detail: Detail, 
        outline_chs: List[OutlineChapterResult], 
        code_desc: List[CodeDescItemResult],
    ) -> str:
        """根据大纲和细纲生成第 idx 章正文。"""
        cache_fname = path.join(
            self.asset_dir,
            'body_' + gen_objs_md5(idx, detail, outline_chs, code_desc) + '.md'
        )
        r = read_text(cache_fname)
        if r: return r
        ques = render_prompt(
            BODY_PMT,
            detail=self._json_dump(detail),
            outline=self._json_dump(outline_chs),
            code_desc=self._json_dump(code_desc),
            i=str(idx + 1),
        )
        res = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=ext_cont_block,
        )
        write_text(cache_fname, res)
        return res

    def check_body(self, body: str, detail: Detail) -> str:
        """校验正文是否符合格式规范，返回修改意见或 [PERFECT/]。"""
        cache_fname = path.join(
            self.asset_dir,
            'body_check_' + gen_objs_md5(body, detail) + '.md'
        )
        r = read_text(cache_fname)
        if r: return r
        detail_str = detail.json()
        ques = render_prompt(BODY_CHK_PMT, body=body, detail=detail_str)
        res = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=ext_cont_block,
        )
        write_text(cache_fname, res)
        return res

    def fix_body(
        self,
        detail: Detail,
        body: str,
        comment: str,
        code_desc: List[CodeDescItemResult],
    ) -> str:
        """根据修改意见和对应源码修改正文。"""
        cache_fname = path.join(
            self.asset_dir,
            'body_fix_' + gen_objs_md5(detail, body, comment, code_desc) + '.md'
        )
        r = read_text(cache_fname)
        if r: return r
        detail_str = detail.json()
        ques = render_prompt(
            BODY_FIX_PMT,
            detail=detail_str,
            body=body,
            comment=comment,
            code_desc=self._json_dump(code_desc),
        )
        res = self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=ext_cont_block,
        )
        write_text(cache_fname, res)
        return res

    @staticmethod
    def _json_dump(obj) -> str:
        if isinstance(obj, BaseModel):
            obj = obj.model_dump()
        elif isinstance(obj, list):
            obj = [
                it.dict() if isinstance(it, BaseModel) else it
                for it in obj
            ]
        return json.dumps(obj, ensure_ascii=False, indent=2)


class BookCheckAgent(BookAgent):

    def __init__(self, args):
        super().__init__(args)
        self.pj_dir = args.dir
        self.asset_dir = path.join(self.pj_dir, 'asset')