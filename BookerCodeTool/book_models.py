from pydantic import BaseModel, field_validator, parse_obj_as
from typing import *

class PartClus(BaseModel):
    no: int
    title: str
    files: List[str]

class FuncExt(BaseModel):
    name: str
    desc: str  
    code: List[str]
    line: str

class ClsExt(BaseModel):
    name: str
    desc: str
    methods: List[FuncExt]

class ClsFuncExt(BaseModel):
    desc: str
    classes: List[ClsExt]
    funcs: List[FuncExt]

class CodeDescItem(ClsFuncExt):
    file: str

class OutlineNode(BaseModel):
    no: int
    name: str
    desc: str
    src: List[str]


class OutlineChapter(BaseModel):
    no: int
    name: str
    desc: str
    nodes: List[OutlineNode]

class OutlinePart(PartClus):
    chapters: List[OutlineChapter]

class SrcAnlsCode(BaseModel):
    file: str
    method_or_func: str
    line: str

class SrcAnlsUnit(BaseModel):
    no: int
    name: str
    points: List[str]
    codes: List[SrcAnlsCode]

class SrcAnlsDetail(BaseModel):
    units: List[SrcAnlsUnit]

class DetailSummary(BaseModel):
    concept: str
    desc: str

class RestDetailExerciseResult(BaseModel):
    no: int
    title: str
    contents: List[str]

class RestDetail(BaseModel):
    learning_targets: List[str]
    code_map: List[str]
    life_analogy: List[str]
    summary: List[DetailSummary]
    exercises: List[RestDetailExerciseResult]

class Detail(SrcAnlsDetail, RestDetail):
    no: int