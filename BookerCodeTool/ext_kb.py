# -*- coding: utf-8 -*-
"""ext-kb 子命令：从 Markdown 提取 JSON 知识库。

- 输入：单个 .md 文件或包含 .md 的目录（默认递归）。
- 输出：每个 Markdown 生成同源 JSON 知识库 <stem>.kb.json。
- 约束：不修改源 MD；不生成新 POC/EXP；不执行代码；不联网；只抽取原文明确事实。

命名转换：ext-kb → ext_kb。非开放工具循环型命令，故建 ext_kb_agent.py。
"""

import os
import re
import json
import hashlib
import logging
import traceback
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from tqdm import tqdm

from . import __version__
from .util import read_text
from .ext_kb_pmt import EXT_KB_PROMPT_VERSION
from .ext_kb_models import (
    KbSource, KbExtractor, KbEntities, KbRelation,
    KbCodeBlock, KbChunk, KbWarning, KbStats, KbDocument,
    KbChunkExtraction,
)
from .ext_kb_agent import ExtKbAgent
from .openai import logger as oai_logger

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(name)s][%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

HEADING_RE = re.compile(r'^(#{1,6})\s+(.*)$')
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})\s*(\S*)')
VALID_SENS = ('public', 'internal', 'restricted')
SCHEMA_VERSION = '1.0'


# ─────────────────────────────────────────────────────────────
# 纯函数：分块与确定性代码块提取（可独立单测）
# ─────────────────────────────────────────────────────────────

def sha256_hex(text: str) -> str:
    return 'sha256:' + hashlib.sha256(text.encode('utf8')).hexdigest()


def find_code_blocks(lines: List[str]) -> List[Dict[str, Any]]:
    """确定性提取 fenced 代码块。返回 start/end(1-based 栅栏行)、language、正文与哈希。"""
    blocks = []
    i = 0
    n = len(lines)
    while i < n:
        m = FENCE_RE.match(lines[i])
        if not m:
            i += 1
            continue
        fence_char = m.group(1)[0]
        fence_len = len(m.group(1))
        lang = m.group(2)
        open_idx = i
        i += 1
        content: List[str] = []
        close_idx = n - 1
        while i < n:
            stripped = lines[i].strip()
            if stripped and set(stripped) == {fence_char} and len(stripped) >= fence_len:
                close_idx = i
                break
            content.append(lines[i])
            i += 1
        # 越过闭合栅栏（或越过未闭合的最后一行），避免把闭合栅栏当作新的开栅栏
        i += 1
        body = '\n'.join(content)
        blocks.append({
            'start': open_idx + 1,
            'end': close_idx + 1,
            'language': lang,
            'content': body,
            'content_hash': sha256_hex(body),
        })
    return blocks


def find_headings(lines: List[str]) -> List[Any]:
    """提取 ATX 标题（#~######），代码块内的伪标题忽略。返回 (line, level, title)。"""
    events = []
    i = 0
    n = len(lines)
    in_code = False
    fence_char = ''
    fence_len = 0
    while i < n:
        line = lines[i]
        m = FENCE_RE.match(line)
        if m:
            if not in_code:
                in_code = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
            elif set(line.strip()) == {fence_char} and len(line.strip()) >= fence_len:
                in_code = False
            i += 1
            continue
        if not in_code:
            hm = HEADING_RE.match(line)
            if hm:
                events.append((i + 1, len(hm.group(1)), hm.group(2).strip()))
        i += 1
    return events


def _text_segments(lines: List[str], sline: int, eline: int) -> List[Dict[str, Any]]:
    """把纯文本区间按空行切成段落片段。"""
    segs: List[Dict[str, Any]] = []
    buf: List[str] = []
    buf_start = None
    for ln in range(sline, eline + 1):
        line = lines[ln - 1]
        if line.strip() == '':
            if buf:
                segs.append({'start': buf_start, 'end': ln - 1, 'text': '\n'.join(buf)})
                buf, buf_start = [], None
        else:
            if buf_start is None:
                buf_start = ln
            buf.append(line)
    if buf:
        segs.append({'start': buf_start, 'end': eline, 'text': '\n'.join(buf)})
    return segs


def _build_segments(
    lines: List[str], sline: int, eline: int,
    code_blocks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """在 [sline, eline] 内按“代码块原子 + 文本段落”切段（代码块正文不切分）。"""
    cb = sorted([c for c in code_blocks if c['start'] >= sline and c['end'] <= eline],
                key=lambda c: c['start'])
    segs: List[Dict[str, Any]] = []
    cur = sline
    for c in cb:
        if c['start'] > cur:
            segs += _text_segments(lines, cur, c['start'] - 1)
        segs.append({
            'start': c['start'], 'end': c['end'],
            'text': '\n'.join(lines[c['start'] - 1:c['end']]),
        })
        cur = c['end'] + 1
    if cur <= eline:
        segs += _text_segments(lines, cur, eline)
    return segs


def _pack_segments(segs: List[Dict[str, Any]], max_chars: int, overlap: int) -> List[Dict[str, Any]]:
    """把片段按字符预算打包成 chunk，相邻 chunk 之间带 overlap 字符重叠。"""
    chunks: List[Dict[str, Any]] = []
    cur: List[Dict[str, Any]] = []

    def cur_len():
        return sum(len(s['text']) for s in cur)

    for seg in segs:
        if cur and cur_len() + len(seg['text']) + 1 > max_chars:
            chunks.append({
                'line_start': cur[0]['start'],
                'line_end': cur[-1]['end'],
                'text': '\n'.join(s['text'] for s in cur),
            })
            tail: List[Dict[str, Any]] = []
            tlen = 0
            for s in reversed(cur):
                if len(s['text']) > overlap or tlen + len(s['text']) > overlap:
                    break
                tail.insert(0, s)
                tlen += len(s['text']) + 1
            cur = tail
        cur.append(seg)
    if cur:
        chunks.append({
            'line_start': cur[0]['start'],
            'line_end': cur[-1]['end'],
            'text': '\n'.join(s['text'] for s in cur),
        })
    return chunks


def _build_sections(
    lines: List[str], events: List[Any],
    code_blocks: List[Dict[str, Any]],
    max_chars: int, overlap: int,
) -> List[Dict[str, Any]]:
    """按标题层级分块；超长 section 二次切分（代码块不切分），保留 heading_path 与行号。"""
    n = len(lines)
    starts: List[Any] = []
    if not events:
        starts.append((1, []))
    else:
        if events[0][0] > 1:
            starts.append((1, []))
        stack: List[Any] = []
        for (ln, level, title) in events:
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, title))
            starts.append((ln, [t for _, t in stack]))
    chunks: List[Dict[str, Any]] = []
    for idx, (sline, hp) in enumerate(starts):
        eline = starts[idx + 1][0] - 1 if idx + 1 < len(starts) else n
        if sline > eline:
            continue
        seg_text = '\n'.join(lines[sline - 1:eline])
        if len(seg_text) <= max_chars:
            chunks.append({
                'heading_path': hp, 'line_start': sline,
                'line_end': eline, 'text': seg_text,
            })
        else:
            segs = _build_segments(lines, sline, eline, code_blocks)
            for pc in _pack_segments(segs, max_chars, overlap):
                pc['heading_path'] = hp
                chunks.append(pc)
    return chunks


def chunk_markdown(
    text: str, max_chars: int, overlap: int,
    code_blocks: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """把 Markdown 文本切成 chunk 列表。每个 chunk 含 heading_path/line_start/line_end/text。"""
    lines = text.split('\n')
    if code_blocks is None:
        code_blocks = find_code_blocks(lines)
    events = find_headings(lines)
    return _build_sections(lines, events, code_blocks, max_chars, overlap)


def extract_code_blocks(text: str) -> List[Dict[str, Any]]:
    """确定性提取文档内所有 fenced 代码块（供 KbCodeBlock 使用）。"""
    return find_code_blocks(text.split('\n'))


# ─────────────────────────────────────────────────────────────
# 编排器
# ─────────────────────────────────────────────────────────────

class ExtKbOrchestrator:
    """编排文件发现、分块、LLM 抽取、聚合与原子写 JSON。"""

    def __init__(self, args):
        self.args = args
        self.agent = ExtKbAgent(args)
        self.model = args.model
        self.pool = ThreadPoolExecutor(max_workers=max(1, args.max_workers))

    # ── 文件发现与输出路径 ─────────────────────────────────

    def discover_files(self) -> List[Dict[str, str]]:
        """发现 MD 文件，返回 [{md, out, doc_id, scan_root}]；去重、跳过隐藏目录与符号链接循环。"""
        found: List[Dict[str, str]] = []
        seen: set = set()
        for p in self.args.paths:
            if os.path.isfile(p):
                if os.path.splitext(p)[1].lower() != '.md':
                    continue
                md = os.path.abspath(p)
                root = os.path.dirname(md)
                if os.path.realpath(md) in seen:
                    continue
                seen.add(os.path.realpath(md))
                found.append(self._pair(md, os.path.relpath(md, root), root))
            elif os.path.isdir(p):
                root = os.path.abspath(p)
                for md in self._walk_md(root):
                    real = os.path.realpath(md)
                    if real in seen:
                        continue
                    seen.add(real)
                    found.append(self._pair(md, os.path.relpath(md, root), root))
            else:
                raise FileNotFoundError(f'路径不存在：{p}')
        return found

    def _walk_md(self, root: str) -> List[str]:
        md_files: List[str] = []
        if self.args.no_recursive:
            for f in sorted(os.listdir(root)):
                fp = os.path.join(root, f)
                if os.path.isfile(fp) and os.path.splitext(f)[1].lower() == '.md':
                    md_files.append(fp)
            return md_files
        for rt, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if not d.startswith('.')]
            for f in sorted(fns):
                if os.path.splitext(f)[1].lower() != '.md':
                    continue
                fp = os.path.join(rt, f)
                if os.path.islink(fp):
                    continue  # 跳过符号链接，避免循环
                md_files.append(fp)
        return md_files

    def _pair(self, md: str, rel: str, scan_root: str) -> Dict[str, str]:
        doc_id = self._doc_id_from_rel(rel)
        return {'md': md, 'out': self._out_path(md, doc_id), 'doc_id': doc_id}

    @staticmethod
    def _doc_id_from_rel(rel: str) -> str:
        rel = rel.replace('\\', '/')
        if rel.endswith('.md'):
            rel = rel[:-3]
        return rel

    def _out_path(self, md: str, doc_id: str) -> str:
        base = doc_id + '.kb.json'
        if self.args.out_dir:
            out = os.path.normpath(os.path.join(os.path.abspath(self.args.out_dir), base))
            outdir = os.path.abspath(self.args.out_dir)
            if not (out == outdir or out.startswith(outdir + os.sep)):
                raise ValueError(f'输出路径越界 out_dir：{out}')
            return out
        return os.path.join(os.path.dirname(md), os.path.basename(base))

    # ── 增量缓存 ─────────────────────────────────────────

    @staticmethod
    def _should_skip(out_path: str, content_hash: str, force: bool) -> bool:
        if force or not os.path.isfile(out_path):
            return False
        try:
            data = json.load(open(out_path, encoding='utf8'))
        except Exception:
            return False
        src = data.get('source', {})
        ext = data.get('extractor', {})
        return (
            src.get('content_hash') == content_hash
            and ext.get('prompt_version') == EXT_KB_PROMPT_VERSION
            and data.get('schema_version') == SCHEMA_VERSION
        )

    # ── 单文件处理 ───────────────────────────────────────

    def process_file(self, md: str, out: str, doc_id: str) -> KbDocument:
        args = self.args
        text = read_text(md) or ''
        lines = text.split('\n')
        size = os.path.getsize(md)
        mtime = os.path.getmtime(md)
        content_hash = sha256_hex(text)

        # 确定性代码块
        code_blocks = find_code_blocks(lines)
        chunks = _build_sections(
            lines, find_headings(lines), code_blocks,
            args.max_chars, args.overlap,
        )
        title = self._doc_title(lines, doc_id)

        # 预计算 chunk_id / text_hash
        for ch in chunks:
            ch['chunk_id'] = f"{doc_id}:{ch['line_start']}-{ch['line_end']}"
            ch['text_hash'] = sha256_hex(ch['text'])

        # 确定性 KbCodeBlock + 归属 chunk
        code_objs: List[KbCodeBlock] = []
        for i, cb in enumerate(code_blocks):
            code_objs.append(KbCodeBlock(
                code_id=f"{doc_id}:code:{i + 1}",
                chunk_id='',
                language=cb['language'],
                purpose='',
                entrypoint=None,
                dependencies=[],
                line_start=cb['start'],
                line_end=cb['end'],
                content_hash=cb['content_hash'],
                content=None if args.no_code_content else cb['content'],
                sensitivity='internal',
            ))
        for ch in chunks:
            ch['code_block_ids'] = [
                c.code_id for c in code_objs
                if ch['line_start'] <= c.line_start and c.line_end <= ch['line_end']
            ]
            for c in code_objs:
                if ch['line_start'] <= c.line_start and c.line_end <= ch['line_end']:
                    c.chunk_id = ch['chunk_id']

        # 逐 chunk LLM 抽取
        warnings: List[KbWarning] = []
        kb_chunks: List[KbChunk] = []
        for ch in chunks:
            chunk_id = ch['chunk_id']
            try:
                ext = self.agent.extract_chunk(
                    source_uri=md,
                    trust_level=args.trust_level,
                    heading_path=ch['heading_path'],
                    line_start=ch['line_start'],
                    line_end=ch['line_end'],
                    chunk_text=ch['text'],
                )
            except KeyboardInterrupt:
                raise
            except Exception as ex:
                if args.fail_fast:
                    raise RuntimeError(f'chunk {chunk_id} 抽取失败且 --fail-fast：{ex}') from ex
                logger.warning('chunk 抽取失败 %s：%s', chunk_id, ex)
                warnings.append(KbWarning(
                    chunk_id=chunk_id, code='llm_parse_failed', message=str(ex),
                ))
                kb_chunks.append(self._failed_chunk(ch))
                continue

            self._backfill_code_blocks(ext, code_objs, ch, warnings)
            rels = self._assign_relations(ext.relations, chunk_id, warnings)
            status = 'partial' if ext.missing_fields else 'ok'
            kb_chunks.append(KbChunk(
                chunk_id=chunk_id,
                heading_path=ch['heading_path'],
                line_start=ch['line_start'],
                line_end=ch['line_end'],
                text_hash=ch['text_hash'],
                summary=ext.summary,
                entities=ext.entities,
                preconditions=ext.preconditions,
                impact=ext.impact,
                detection=ext.detection,
                mitigation=ext.mitigation,
                code_block_ids=ch['code_block_ids'],
                relations=rels,
                confidence=self._clamp(ext.confidence),
                missing_fields=ext.missing_fields,
                sensitivity=ext.sensitivity if ext.sensitivity in VALID_SENS else 'internal',
                extraction_status=status,
                evidence_quote=ext.evidence_quote,
                error=None,
            ))

        # 文档级实体（供关系校验）
        known = self._known_entities(kb_chunks)

        # 聚合
        doc_entities = self._merge_entities([ch.entities for ch in kb_chunks])
        doc_relations = self._dedup_relations(
            [r for ch in kb_chunks for r in ch.relations], known,
        )
        doc_summary = self._doc_summary(kb_chunks)
        failed = sum(1 for c in kb_chunks if c.extraction_status == 'failed')

        doc = KbDocument(
            schema_version=SCHEMA_VERSION,
            doc_id=doc_id,
            source=KbSource(
                path=md,
                content_hash=content_hash,
                size=size,
                mtime=mtime,
                trust_level=args.trust_level,
            ),
            extractor=KbExtractor(
                version=__version__,
                model=self.model,
                prompt_version=EXT_KB_PROMPT_VERSION,
                generated_at=datetime.now(timezone.utc).isoformat(),
            ),
            title=title,
            summary=doc_summary,
            entities=doc_entities,
            chunks=kb_chunks,
            code_blocks=code_objs,
            relations=doc_relations,
            warnings=warnings,
            stats=KbStats(
                chunks=len(kb_chunks),
                code_blocks=len(code_objs),
                relations=len(doc_relations),
                failed_chunks=failed,
                warnings=len(warnings),
            ),
        )
        doc.model_validate(doc.model_dump())  # 自检
        return doc

    def _failed_chunk(self, ch: Dict[str, Any]) -> KbChunk:
        return KbChunk(
            chunk_id=ch['chunk_id'],
            heading_path=ch['heading_path'],
            line_start=ch['line_start'],
            line_end=ch['line_end'],
            text_hash=ch['text_hash'],
            summary='',
            entities=KbEntities(),
            preconditions=[],
            impact=None,
            detection=[],
            mitigation=[],
            code_block_ids=ch.get('code_block_ids', []),
            relations=[],
            confidence=0.0,
            missing_fields=[],
            sensitivity='internal',
            extraction_status='failed',
            evidence_quote='',
            error='llm_parse_failed',
        )

    def _backfill_code_blocks(
        self, ext: KbChunkExtraction,
        code_objs: List[KbCodeBlock],
        ch: Dict[str, Any],
        warnings: List[KbWarning],
    ):
        """按行号把 LLM 元数据回填到确定性代码块；行号不匹配则 warning。"""
        in_chunk = [c for c in code_objs if c.chunk_id == ch['chunk_id']]
        for e in ext.code_blocks:
            es, ee = e.line_start, e.line_end
            exact = [c for c in in_chunk
                     if c.line_start <= es and ee <= c.line_end]
            overlap = [c for c in in_chunk
                       if c.line_start <= ee and es <= c.line_end]
            chosen = exact or overlap
            if not chosen:
                warnings.append(KbWarning(
                    chunk_id=ch['chunk_id'],
                    code='code_block_range_mismatch',
                    message=f'代码块行号 {es}-{ee} 未匹配到确定性代码块',
                ))
                continue
            c = chosen[0]
            c.purpose = e.purpose or c.purpose
            c.entrypoint = e.entrypoint or c.entrypoint
            if e.dependencies:
                c.dependencies = e.dependencies
            if e.language and not c.language:
                c.language = e.language
            if e.sensitivity in VALID_SENS:
                c.sensitivity = e.sensitivity

    def _assign_relations(
        self, rels: List[KbRelation], chunk_id: str, warnings: List[KbWarning],
    ) -> List[KbRelation]:
        for r in rels:
            r.chunk_id = chunk_id
            r.confidence = self._clamp(r.confidence)
        return rels

    @staticmethod
    def _known_entities(chunks: List[KbChunk]) -> set:
        known: set = set()
        for ch in chunks:
            e = ch.entities
            known |= set(
                e.cve + e.cwe + e.attack_technique + e.product +
                e.version_range + e.protocol + e.port + e.tool + e.actor
            )
        return known

    def _dedup_relations(
        self, rels: List[KbRelation], known: set,
    ) -> List[KbRelation]:
        """校验实体存在性并去重；不合法丢弃并 warning。"""
        out: List[KbRelation] = []
        seen = set()
        for r in rels:
            if r.source_id not in known or r.target_id not in known:
                logger.warning(
                    'relation_entity_missing: %s %s -> %s %s',
                    r.source_type, r.source_id, r.target_type, r.target_id,
                )
                continue
            key = (r.source_type, r.source_id, r.type,
                   r.target_type, r.target_id, r.chunk_id)
            if key in seen:
                continue
            seen.add(key)
            out.append(r)
        return out

    @staticmethod
    def _merge_entities(ents: List[KbEntities]) -> KbEntities:
        merged = KbEntities()
        for e in ents:
            for f in ('cve', 'cwe', 'attack_technique', 'product',
                     'version_range', 'protocol', 'port', 'tool', 'actor'):
                vals = getattr(e, f)
                for v in vals:
                    if v not in getattr(merged, f):
                        getattr(merged, f).append(v)
        return merged

    @staticmethod
    def _doc_summary(chunks: List[KbChunk], limit: int = 3) -> str:
        seen = set()
        out: List[str] = []
        for ch in chunks:
            if ch.extraction_status == 'failed' or not ch.summary:
                continue
            if ch.summary in seen:
                continue
            seen.add(ch.summary)
            out.append(ch.summary)
            if len(out) >= limit:
                break
        return ' '.join(out)

    @staticmethod
    def _clamp(x: Any) -> float:
        try:
            return max(0.0, min(1.0, float(x)))
        except Exception:
            return 0.0

    @staticmethod
    def _doc_title(lines: List[str], doc_id: str) -> str:
        for (ln, level, title) in find_headings(lines):
            if level == 1:
                return title
        # 无 H1：退化为文件名 stem
        stem = doc_id.replace('\\', '/').split('/')[-1]
        return stem or doc_id

    # ── 失败隔离的单文件处理 ─────────────────────────────

    def process_file_safe(self, md: str, out: str, doc_id: str) -> Dict[str, Any]:
        text = read_text(md)
        content_hash = sha256_hex(text or '')
        if self._should_skip(out, content_hash, self.args.force):
            logger.info('skip（缓存命中）：%s', md)
            return {'md': md, 'out': out, 'ok': True, 'skipped': True,
                    'chunks': 0, 'warnings': 0}
        try:
            doc = self.process_file(md, out, doc_id)
        except KeyboardInterrupt:
            raise
        except Exception as ex:
            logger.error('处理失败 %s：%s', md, ex)
            if self.args.debug:
                logger.debug(traceback.format_exc())
            return {'md': md, 'out': out, 'ok': False, 'skipped': False,
                    'error': str(ex)}

        if self.args.strict and doc.stats.failed_chunks > 0:
            logger.error('strict：%s 有 %d 个 chunk 失败', md, doc.stats.failed_chunks)
            return {'md': md, 'out': out, 'ok': False, 'skipped': False,
                    'chunks': doc.stats.chunks,
                    'failed': doc.stats.failed_chunks,
                    'error': f'{doc.stats.failed_chunks} 个 chunk 失败（strict）'}

        self._atomic_write(out, doc)
        logger.info(
            '%s -> %s（chunks=%d, code_blocks=%d, failed=%d, warnings=%d）',
            md, out, doc.stats.chunks, doc.stats.code_blocks,
            doc.stats.failed_chunks, doc.stats.warnings,
        )
        return {'md': md, 'out': out, 'ok': True, 'skipped': False,
                'chunks': doc.stats.chunks,
                'failed': doc.stats.failed_chunks,
                'warnings': doc.stats.warnings}

    @staticmethod
    def _atomic_write(out: str, doc: KbDocument):
        d = os.path.dirname(out)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = out + '.tmp'
        with open(tmp, 'w', encoding='utf8') as f:
            f.write(doc.model_dump_json(indent=2))
        os.replace(tmp, out)

    # ── 主流程 ───────────────────────────────────────────

    def run(self) -> int:
        args = self.args
        try:
            pairs = self.discover_files()
        except (FileNotFoundError, ValueError) as ex:
            logger.error(str(ex))
            raise SystemExit(2)

        if not pairs:
            logger.warning('未发现任何 Markdown 文件')
            return 0

        if args.dry_run:
            for pr in pairs:
                print(f'{pr["md"]} -> {pr["out"]}')
            logger.info('dry-run：共 %d 个文件，未调用 LLM', len(pairs))
            return 0

        results: List[Dict[str, Any]] = []
        with self.pool:
            hdls = {
                self.pool.submit(self.process_file_safe, pr['md'], pr['out'], pr['doc_id']): pr
                for pr in pairs
            }
            for h in tqdm(as_completed(hdls), total=len(hdls)):
                results.append(h.result())

        failed = [r for r in results if not r['ok']]
        skipped = sum(1 for r in results if r.get('skipped'))
        done = len(results) - len(failed) - skipped
        logger.info(
            '完成：成功 %d，跳过 %d，失败 %d（共 %d）',
            done, skipped, len(failed), len(results),
        )
        for r in failed:
            logger.error('失败 %s：%s', r['md'], r.get('error'))

        if failed and args.strict:
            raise SystemExit(1)
        return 0


# ─────────────────────────────────────────────────────────────
# 入口与子命令注册
# ─────────────────────────────────────────────────────────────

def ext_kb_handle(args):
    """ext-kb 入口函数。"""
    if getattr(args, 'debug', False):
        logger.setLevel(logging.DEBUG)
        oai_logger.setLevel(logging.DEBUG)
    return ExtKbOrchestrator(args).run()


def reg_subparser(subparsers):
    p = subparsers.add_parser(
        "ext-kb",
        help="从 Markdown 提取 JSON 知识库",
    )
    p.add_argument('paths', nargs='+', help='MD 文件或包含 MD 的目录')
    p.add_argument('-o', '--out-dir', default=None, help='输出目录；默认与源文件同目录')
    p.add_argument('--no-recursive', action='store_true', help='目录只扫描一层')
    p.add_argument('--force', action='store_true', help='忽略缓存，强制重跑')
    p.add_argument('--dry-run', action='store_true', help='只列出文件与输出路径，不调用 LLM')
    p.add_argument('--strict', action='store_true', help='任一文件失败则返回非零并中止')
    p.add_argument('--max-chars', type=int, default=6000, help='单 chunk 最大字符数')
    p.add_argument('--overlap', type=int, default=200, help='二次切分重叠字符数')
    p.add_argument('--max-workers', type=int, default=4, help='文件级并发数')
    p.add_argument('--trust-level', default='internal',
                   help='写入 source.trust_level')
    p.add_argument('--no-code-content', action='store_true',
                   help='代码块只存 hash/行号，不存正文')
    p.add_argument('--fail-fast', action='store_true',
                   help='单文件内部失败立即中止该文件')
    p.set_defaults(func=ext_kb_handle)
    return p
