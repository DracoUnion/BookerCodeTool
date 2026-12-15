# -*- coding: utf-8 -*-
"""ext-kb 子命令智能体：逐 chunk 调用 LLM 抽取结构化 JSON。

复用 `util.render_prompt` / `parse_obj_as`，
经 `OpenAIClient.ask_chatgpt_retry`（内部即 `call_llm_retry`）调用 LLM，
解析为 `KbChunkExtraction`，失败由调用方（编排器）兜底为 failed chunk。
"""

import json
import re
import json_repair
import logging

from pydantic import parse_obj_as

from .util import render_prompt
from .openai import OpenAIClient
from .ext_kb_pmt import EXT_KB_CHUNK_PMT, EXT_KB_PROMPT_VERSION
from .ext_kb_models import KbChunkExtraction

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s][%(name)s][%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)


class ExtKbAgent:
    """封装 LLM 单 chunk 抽取调用。"""

    def __init__(self, args):
        self.args = args
        self.model = args.model
        self.prompt_version = EXT_KB_PROMPT_VERSION
        self.llm = OpenAIClient.from_args(args)

    def extract_chunk(
        self,
        source_uri: str,
        trust_level: str,
        heading_path,
        line_start: int,
        line_end: int,
        chunk_text: str,
    ) -> KbChunkExtraction:
        """抽取单个 chunk，返回 KbChunkExtraction；LLM 失败时抛出异常。"""
        ques = render_prompt(
            EXT_KB_CHUNK_PMT,
            source_uri=source_uri,
            heading_path=' > '.join(heading_path),
            trust_level=trust_level,
            line_start=str(line_start),
            line_end=str(line_end),
            chunk_text=chunk_text,
        )

        def _raw_json(s):
            m = re.search(r'```[\w]*([\s\S]+)```', s)
            return m.group(1) if m else s

        def parse_output(s):
            raw = _raw_json(s).strip()
            try:
                obj = json.loads(raw)          # 严格解析
            except Exception:
                obj = json_repair.loads(raw)  # 兜底一次：修复再解析
            return parse_obj_as(KbChunkExtraction, obj)

        return self.llm.ask_chatgpt_retry(
            ques, self.model, self.args,
            parse_output=parse_output,
        )
