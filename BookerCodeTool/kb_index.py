# -*- coding: utf-8 -*-
"""知识库离线索引构建 CLI。

把 asset/ 中四类安全知识库资产读入只读 SQLite 索引（默认 ~/.bookercode/kb/kb.sqlite）：
  security-kg parquet -> kg_spo
  CVE2CAPEC jsonl.gz   -> cve_chain
  sigma.tgz / yara.tgz -> rules + rules_fts
  uvid.tgz             -> uvid

供 PentestTools/KbMixin 的 tool_kb_* 只读查询；索引文件不入库，默认放仓库外。

用法：
    python -m BookerCodeTool.kb_index build \
        --asset-dir asset --out ~/.bookercode/kb/kb.sqlite \
        [--license-allowlist DRL-1.1,MIT,...] [--exclude-license Elastic-2.0,GPL-2.0] \
        [--max-preview-lines 40] [--rebuild]
    python -m BookerCodeTool.kb_index stats --index ~/.bookercode/kb/kb.sqlite
    python -m BookerCodeTool.kb_index sample --index ... --table cve_chain --limit 1
"""

import argparse
import glob
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from os import path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import yaml  # Sigma YAML 头部解析；缺失时退化为正则兜底
except Exception:  # pragma: no cover - 依赖环境问题
    yaml = None

try:
    import pyarrow.parquet as _pq  # 读 security-kg parquet
except Exception:  # pragma: no cover
    _pq = None

logger = logging.getLogger(__name__)

DEFAULT_INDEX_PATH = path.expanduser("~/.bookercode/kb/kb.sqlite")
DEFAULT_EXCLUDE_LICENSE = "Elastic-2.0,GPL-2.0"
DEFAULT_MAX_PREVIEW_LINES = 40
PARQUET_BATCH = 100_000
SQL_BATCH = 10_000

KG_COL_ALIASES = {
    "subject": ("subject", "s"),
    "predicate": ("predicate", "p"),
    "object": ("object", "o"),
    "object_type": ("object_type", "type"),
    "meta": ("meta",),
}
META_KEEP_KEYS = ("references", "cvss", "confidence")

DDL = [
    "CREATE TABLE IF NOT EXISTS kg_spo ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "subject TEXT NOT NULL, predicate TEXT NOT NULL, object TEXT NOT NULL,"
    "object_type TEXT, meta TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_kg_subject ON kg_spo(subject)",
    "CREATE INDEX IF NOT EXISTS idx_kg_object ON kg_spo(object)",
    "CREATE INDEX IF NOT EXISTS idx_kg_predicate ON kg_spo(predicate)",
    "CREATE TABLE IF NOT EXISTS cve_chain ("
    "cve TEXT PRIMARY KEY, cwe TEXT, capec TEXT, attack TEXT, d3fend TEXT, atlas TEXT, raw TEXT)",
    "CREATE TABLE IF NOT EXISTS rules ("
    "rule_id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT, attck_tags TEXT,"
    "license TEXT, origin TEXT, file_path TEXT, preview TEXT, content_hash TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_rules_type ON rules(type)",
    "CREATE INDEX IF NOT EXISTS idx_rules_attck ON rules(attck_tags)",
    "CREATE TABLE IF NOT EXISTS uvid ("
    "cve TEXT PRIMARY KEY, data TEXT)",
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)",
]

ATTACK_RE = re.compile(r"attack[:\.\s/]*t(\d{4})", re.I)
YARA_RULE_RE = re.compile(r"\brule\s+([A-Za-z_][\w]*)", re.I)
YARA_META_KV_RE = re.compile(r'^\s*([A-Za-z_][\w]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$')

TABLES_WHITELIST = ("kg_spo", "cve_chain", "rules", "uvid", "meta", "rules_fts")


def parse_allowlist(value: Optional[str]) -> Set[str]:
    """逗号分隔的许可列表 -> 小写集合。"""
    if not value:
        return set()
    return {x.strip().lower() for x in str(value).split(",") if x.strip()}


def _pick(row: Dict[str, Any], aliases: Tuple[str, ...]) -> Optional[str]:
    for a in aliases:
        if a in row and row[a] is not None:
            return str(row[a])
    return None


def _trim_meta_value(meta: Any) -> str:
    """只保留 meta 中轻量字段，避免索引膨胀；返回 JSON 字符串。"""
    if meta is None:
        return ""
    if isinstance(meta, str):
        try:
            obj = json.loads(meta)
        except Exception:
            return meta
    elif isinstance(meta, dict):
        obj = meta
    elif isinstance(meta, (list, tuple)):
        # pyarrow map 列会被还原为键值对列表
        try:
            obj = dict(meta)
        except Exception:
            return str(meta)
    else:
        return str(meta)
    if isinstance(obj, dict):
        obj = {k: obj[k] for k in META_KEEP_KEYS if k in obj}
    return json.dumps(obj, ensure_ascii=False)


def _to_unique_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, str):
        parts = [x.strip() for x in re.split(r"[,;|]", v) if x.strip()]
    elif isinstance(v, (list, tuple, set)):
        parts = [str(x).strip() for x in v if str(x).strip()]
    else:
        parts = [str(v).strip()]
    seen = set()
    out = []
    for x in parts:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _asset_fingerprint(asset_dir: str) -> str:
    """按 asset/ 文件 mtime+size 计算指纹，用于 build 幂等判断。"""
    h = hashlib.sha256()
    if not path.isdir(asset_dir):
        return h.hexdigest()
    files = []
    for root, _, fnames in os.walk(asset_dir):
        for f in fnames:
            files.append(path.relpath(path.join(root, f), asset_dir))
    for rel in sorted(files):
        fp = path.join(asset_dir, rel)
        try:
            st = os.stat(fp)
        except OSError:
            continue
        h.update(rel.encode("utf8")); h.update(b"\0")
        h.update(str(st.st_mtime_ns).encode()); h.update(b"\0")
        h.update(str(st.st_size).encode()); h.update(b"\n")
    return h.hexdigest()


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _create_schema(conn: sqlite3.Connection) -> bool:
    cur = conn.cursor()
    for stmt in DDL:
        cur.execute(stmt)
    conn.commit()
    fts5 = False
    try:
        cur.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS rules_fts USING fts5("
            "rule_id, name, preview, attck_tags)"
        )
        conn.commit()
        fts5 = True
    except sqlite3.Error as ex:
        logger.warning("FTS5 不可用，rules 检索将退化为 LIKE：%s", ex)
        try:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS rules_fts ("
                "rule_id TEXT, name TEXT, preview TEXT, attck_tags TEXT)"
            )
            conn.commit()
        except sqlite3.Error:
            pass
    return fts5


def _import_security_kg(conn: sqlite3.Connection, cur: sqlite3.Cursor,
                        asset_dir: str) -> int:
    total = 0
    if _pq is None:
        logger.warning("pyarrow 不可用，跳过 security-kg parquet 导入")
        return 0
    for fp in sorted(glob.glob(path.join(asset_dir, "security-kg.part-*.parquet"))):
        try:
            pf = _pq.ParquetFile(fp)
            for batch in pf.iter_batches(batch_size=PARQUET_BATCH):
                params = []
                for row in batch.to_pylist():
                    subject = _pick(row, KG_COL_ALIASES["subject"])
                    predicate = _pick(row, KG_COL_ALIASES["predicate"])
                    obj = _pick(row, KG_COL_ALIASES["object"])
                    if not subject or not predicate or not obj:
                        continue
                    object_type = _pick(row, KG_COL_ALIASES["object_type"])
                    meta = _trim_meta_value(_pick(row, KG_COL_ALIASES["meta"]))
                    params.append((subject, predicate, obj, object_type, meta))
                if params:
                    cur.executemany(
                        "INSERT INTO kg_spo(subject,predicate,object,object_type,meta) "
                        "VALUES (?,?,?,?,?)", params)
                    total += len(params)
                    conn.commit()
        except Exception as ex:
            logger.exception("security-kg 导入失败 %s: %s", fp, ex)
    return total


def _import_cve_chain(conn: sqlite3.Connection, cur: sqlite3.Cursor,
                      asset_dir: str) -> int:
    total = 0
    for fp in sorted(glob.glob(path.join(asset_dir, "CVE-*.jsonl.gz"))):
        batch: List[Tuple[str, str, str, str, str, str, str]] = []
        try:
            with gzip.open(fp, "rt", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(rec, dict) or not rec:
                        continue
                    cve = (rec.get("cve_id") or rec.get("cve") or "").strip().upper()
                    if not cve:
                        continue
                    row = (
                        cve,
                        json.dumps(_to_unique_list(rec.get("cwe_ids", rec.get("cwe", rec.get("cwe_id")))),
                                   ensure_ascii=False),
                        json.dumps(_to_unique_list(rec.get("capec_ids", rec.get("capec", rec.get("capec_id")))),
                                   ensure_ascii=False),
                        json.dumps(_to_unique_list(rec.get("attack_ids", rec.get("attack_techniques",
                                                                   rec.get("attack", rec.get("att&ck"))))),
                                   ensure_ascii=False),
                        json.dumps(_to_unique_list(rec.get("d3fend_ids", rec.get("d3fend"))),
                                   ensure_ascii=False),
                        json.dumps(_to_unique_list(rec.get("atlas_ids", rec.get("atlas"))),
                                   ensure_ascii=False),
                        json.dumps(rec, ensure_ascii=False),
                    )
                    batch.append(row)
                    if len(batch) >= SQL_BATCH:
                        cur.executemany(
                            "INSERT OR REPLACE INTO cve_chain(cve,cwe,capec,attack,d3fend,atlas,raw) "
                            "VALUES (?,?,?,?,?,?,?)", batch)
                        total += len(batch)
                        batch.clear()
                        conn.commit()
        except Exception as ex:
            logger.exception("CVE2CAPEC 导入失败 %s: %s", fp, ex)
        if batch:
            cur.executemany(
                "INSERT OR REPLACE INTO cve_chain(cve,cwe,capec,attack,d3fend,atlas,raw) "
                "VALUES (?,?,?,?,?,?,?)", batch)
            total += len(batch)
            conn.commit()
    return total


def _extract_attck_tags(tags: List[str], text: str) -> List[str]:
    found = set()
    for t in tags or []:
        m = ATTACK_RE.search(str(t))
        if m:
            found.add("T" + m.group(1))
    for m in ATTACK_RE.finditer(text):
        found.add("T" + m.group(1))
    return sorted(found)


def _parse_sigma_text(text: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "title": "", "id": "", "tags": [], "author": "", "license": "unknown", "description": "",
    }
    if yaml:
        try:
            data = yaml.safe_load(text)
            if isinstance(data, dict):
                info["title"] = str(data.get("title") or "")
                info["id"] = str(data.get("id") or "")
                tags = data.get("tags") or []
                if isinstance(tags, str):
                    tags = [tags]
                info["tags"] = [str(t) for t in tags]
                info["author"] = str(data.get("author") or "")
                lic = data.get("license")
                info["license"] = str(lic).strip() if lic else "unknown"
                info["description"] = str(data.get("description") or data.get("summary") or "")
                return info
        except Exception:
            pass
    m = re.search(r"^\s*title:\s*(.+?)\s*$", text, re.M)
    if m:
        info["title"] = m.group(1).strip()
    m = re.search(r"^\s*id:\s*(.+?)\s*$", text, re.M)
    if m:
        info["id"] = m.group(1).strip()
    m = re.search(r"^\s*author:\s*(.+?)\s*$", text, re.M)
    if m:
        info["author"] = m.group(1).strip()
    m = re.search(r"^\s*license:\s*(.+?)\s*$", text, re.M)
    if m:
        info["license"] = m.group(1).strip() or "unknown"
    return info


def _parse_yara_text(text: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "name": "", "license": "unknown", "author": "", "reference": "", "tags": [],
    }
    m = YARA_RULE_RE.search(text)
    if m:
        info["name"] = m.group(1)
    m = re.search(r"\bmeta\s*:\s*\n(.*?)(?=\n\s*(?:condition|strings|rule)\b|\Z)",
                  text, re.S | re.I | re.M)
    if m:
        for line in m.group(1).splitlines():
            mm = YARA_META_KV_RE.match(line)
            if mm:
                k, v = mm.group(1).lower(), mm.group(2)
                if k == "license":
                    info["license"] = v
                elif k == "author":
                    info["author"] = v
                elif k == "reference":
                    info["reference"] = v
    info["tags"] = re.findall(r'attck\s*=\s*"([^"]*)"', text)
    return info


def _import_rules(conn: sqlite3.Connection, cur: sqlite3.Cursor, asset_dir: str,
                  max_preview_lines: int, fts5: bool) -> int:
    total = 0
    archives = []
    for name, origin in (("sigma.tgz", "sigma"), ("yara.tgz", "yara")):
        fp = path.join(asset_dir, name)
        if path.isfile(fp):
            archives.append((fp, origin))
    tmpdir = tempfile.mkdtemp(prefix="kb_rules_")
    try:
        for fp, origin in archives:
            try:
                with tarfile.open(fp, "r:gz") as tar:
                    tar.extractall(tmpdir)
            except Exception as ex:
                logger.exception("解压 %s 失败: %s", fp, ex)
                continue
            batch: List[Tuple[Any, ...]] = []
            fts_batch: List[Tuple[str, str, str, str]] = []
            for root, _, fnames in os.walk(tmpdir):
                for f in fnames:
                    ext = path.splitext(f)[1].lower()
                    if origin == "sigma" and ext not in (".yml", ".yaml"):
                        continue
                    if origin == "yara" and ext not in (".yar", ".ya"):
                        continue
                    fpath = path.join(root, f)
                    try:
                        with open(fpath, encoding="utf-8", errors="ignore") as fh:
                            text = fh.read()
                    except Exception:
                        continue
                    rel = path.relpath(fpath, tmpdir).replace("\\", "/")
                    if origin == "sigma":
                        info = _parse_sigma_text(text)
                    else:
                        info = _parse_yara_text(text)
                    rule_id = rel
                    name = (info.get("title") or info.get("id") or info.get("name")
                            or path.splitext(f)[0])
                    attck_tags = _extract_attck_tags(info.get("tags", []), text)
                    license = info.get("license") or "unknown"
                    preview = "\n".join(text.splitlines()[:max_preview_lines])
                    content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
                    batch.append((rule_id, origin, name,
                                  json.dumps(attck_tags, ensure_ascii=False),
                                  license, origin, rel, preview, content_hash))
                    if fts5:
                        fts_batch.append((rule_id, name, preview,
                                          json.dumps(attck_tags, ensure_ascii=False)))
                    if len(batch) >= SQL_BATCH:
                        cur.executemany(
                            "INSERT OR REPLACE INTO rules(rule_id,type,name,attck_tags,"
                            "license,origin,file_path,preview,content_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                            batch)
                        if fts5:
                            cur.executemany(
                                "INSERT OR REPLACE INTO rules_fts(rule_id,name,preview,attck_tags) "
                                "VALUES (?,?,?,?)", fts_batch)
                        total += len(batch)
                        batch.clear()
                        fts_batch.clear()
                        conn.commit()
            if batch:
                cur.executemany(
                    "INSERT OR REPLACE INTO rules(rule_id,type,name,attck_tags,"
                    "license,origin,file_path,preview,content_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                    batch)
                if fts5:
                    cur.executemany(
                        "INSERT OR REPLACE INTO rules_fts(rule_id,name,preview,attck_tags) "
                        "VALUES (?,?,?,?)", fts_batch)
                total += len(batch)
                conn.commit()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return total


def _uvid_key(rec: Dict[str, Any], idx: int) -> str:
    for k in ("cve", "cve_id", "CVE", "record_id", "id"):
        v = rec.get(k)
        if v:
            return str(v).strip()
    return f"row_{idx}"


def _uvid_data(rec: Dict[str, Any]) -> str:
    rec = dict(rec)
    ss = rec.get("security_summary")
    if isinstance(ss, str) and len(ss) > 4096:
        rec["security_summary"] = ss[:4096] + "...[truncated]"
    return json.dumps(rec, ensure_ascii=False)


def _import_uvid(conn: sqlite3.Connection, cur: sqlite3.Cursor,
                 asset_dir: str) -> int:
    total = 0
    archive = path.join(asset_dir, "uvid.tgz")
    tmpdir = tempfile.mkdtemp(prefix="kb_uvid_")
    try:
        if not path.isfile(archive):
            return 0
        try:
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(tmpdir)
        except Exception as ex:
            logger.exception("解压 %s 失败: %s", archive, ex)
            return 0
        target = None
        for root, _, fnames in os.walk(tmpdir):
            for f in fnames:
                ext = path.splitext(f)[1].lower()
                if ext in (".jsonl", ".json", ".parquet"):
                    target = path.join(root, f)
                    break
            if target:
                break
        if not target:
            logger.warning("uvid.tgz 中未发现 jsonl/parquet 记录文件")
            return 0
        if target.endswith(".parquet"):
            if _pq is None:
                logger.warning("pyarrow 不可用，跳过 uvid parquet 导入")
                return 0
            for row in _pq.read_table(target).to_pylist():
                rec = {k: v for k, v in row.items() if v is not None}
                key = _uvid_key(rec, 0)
                cur.execute("INSERT OR REPLACE INTO uvid(cve, data) VALUES (?,?)",
                            (key, _uvid_data(rec)))
                total += 1
        else:
            with open(target, encoding="utf-8", errors="ignore") as f:
                for i, line in enumerate(f):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(rec, dict) or not rec:
                        continue
                    key = _uvid_key(rec, i)
                    cur.execute("INSERT OR REPLACE INTO uvid(cve, data) VALUES (?,?)",
                                (key, _uvid_data(rec)))
                    total += 1
        conn.commit()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return total


def build(asset_dir: str = "asset", out: str = DEFAULT_INDEX_PATH,
          license_allowlist: Optional[Set[str]] = None,
          exclude_license: Optional[Set[str]] = None,
          max_preview_lines: int = DEFAULT_MAX_PREVIEW_LINES,
          rebuild: bool = False) -> Dict[str, Any]:
    """构建知识库索引。幂等：未 --rebuild 且 asset/ 指纹未变时跳过。"""
    out = path.abspath(out)
    asset_dir = path.abspath(asset_dir)
    license_allowlist = license_allowlist or set()
    exclude_license = exclude_license or parse_allowlist(DEFAULT_EXCLUDE_LICENSE)
    tmp = out + ".tmp"
    fingerprint = _asset_fingerprint(asset_dir)

    if not rebuild and path.exists(out):
        try:
            old = sqlite3.connect(f"file:{out}?mode=ro", uri=True)
            row = old.execute("SELECT value FROM meta WHERE key='asset_fingerprint'").fetchone()
            old.close()
            if row and row[0] == fingerprint:
                logger.info("知识库索引已是最新，跳过构建：%s", out)
                return {"ok": True, "skipped": True, "out": out, "fingerprint": fingerprint}
        except sqlite3.Error:
            pass

    if path.exists(tmp):
        os.remove(tmp)
    os.makedirs(path.dirname(out) or ".", exist_ok=True)
    conn = sqlite3.connect(tmp)
    try:
        conn.execute("PRAGMA synchronous=OFF")
        fts5 = _create_schema(conn)
        cur = conn.cursor()
        counts = {
            "kg_spo": _import_security_kg(conn, cur, asset_dir),
            "cve_chain": _import_cve_chain(conn, cur, asset_dir),
            "rules": _import_rules(conn, cur, asset_dir, max_preview_lines, fts5),
            "uvid": _import_uvid(conn, cur, asset_dir),
        }
        now = _now_iso()
        cur.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?,?)", [
            ("built_at", now),
            ("asset_fingerprint", fingerprint),
            ("fts5", "1" if fts5 else "0"),
            ("license_allowlist", ",".join(sorted(license_allowlist))),
            ("exclude_license", ",".join(sorted(exclude_license))),
        ] + [(f"counts_{t}", str(n)) for t, n in counts.items()])
        conn.commit()
    finally:
        conn.close()
    os.replace(tmp, out)
    logger.info("知识库索引构建完成：%s (kg_spo=%d cve_chain=%d rules=%d uvid=%d)",
                out, counts["kg_spo"], counts["cve_chain"], counts["rules"], counts["uvid"])
    return {"ok": True, "skipped": False, "out": out, "counts": counts,
            "fingerprint": fingerprint}


def build_from_args(args: Any) -> Dict[str, Any]:
    """供 pentest --rebuild-kb-index 调用。"""
    return build(
        asset_dir=getattr(args, "kb_asset_dir", "asset") or "asset",
        out=getattr(args, "kb_index", None) or getattr(args, "out", None)
        or DEFAULT_INDEX_PATH,
        license_allowlist=parse_allowlist(getattr(args, "kb_license_allowlist", "")),
        exclude_license=parse_allowlist(getattr(args, "kb_exclude_license", DEFAULT_EXCLUDE_LICENSE)),
        max_preview_lines=getattr(args, "kb_max_preview_lines", DEFAULT_MAX_PREVIEW_LINES),
        rebuild=True,
    )


def stats(index_path: str = DEFAULT_INDEX_PATH) -> Dict[str, Any]:
    """读取索引统计（只读）。"""
    result: Dict[str, Any] = {
        "index_path": index_path,
        "exists": path.isfile(index_path),
        "tables": {},
    }
    if not path.isfile(index_path):
        return result
    conn = sqlite3.connect(f"file:{index_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        for t in TABLES_WHITELIST:
            try:
                row = cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()
                result["tables"][t] = row[0] if row else 0
            except sqlite3.Error:
                result["tables"][t] = 0
        result["rule_types"] = {}
        try:
            for k, v in cur.execute("SELECT type, COUNT(*) FROM rules GROUP BY type"):
                result["rule_types"][k] = v
        except sqlite3.Error:
            pass
        result["cve_years"] = []
        try:
            years = set()
            for (cve,) in cur.execute("SELECT cve FROM cve_chain"):
                if cve and len(cve) >= 10 and cve[4:8].isdigit():
                    years.add(cve[4:8])
            result["cve_years"] = sorted(years)
        except sqlite3.Error:
            pass
        result["meta"] = {}
        try:
            for k, v in cur.execute("SELECT key, value FROM meta"):
                result["meta"][k] = v
        except sqlite3.Error:
            pass
    finally:
        conn.close()
    return result


def sample(index_path: str = DEFAULT_INDEX_PATH, table: str = "kg_spo",
           limit: int = 5) -> List[Dict[str, Any]]:
    """抽样表内容（只读）。"""
    if table not in TABLES_WHITELIST:
        raise ValueError(f"非法表名：{table}")
    conn = sqlite3.connect(f"file:{index_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cur.execute(f"SELECT * FROM {table} LIMIT ?", (max(0, int(limit)),))
        cols = [d[0] for d in cur.description] if cur.description else []
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        conn.close()


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO,
                        format="[%(asctime)s][%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(prog="BookerCodeTool.kb_index",
                                     description="知识库离线索引构建工具")
    sub = parser.add_subparsers(dest="command", required=True)

    pb = sub.add_parser("build", help="从 asset/ 构建 SQLite 索引")
    pb.add_argument("--asset-dir", default="asset",
                    help="资产目录（缺省 asset）")
    pb.add_argument("--out", default=DEFAULT_INDEX_PATH,
                    help=f"索引输出路径（缺省 {DEFAULT_INDEX_PATH}）")
    pb.add_argument("--license-allowlist", default="",
                    help="许可正向白名单，逗号分隔")
    pb.add_argument("--exclude-license", default=DEFAULT_EXCLUDE_LICENSE,
                    help="许可排除名单，逗号分隔")
    pb.add_argument("--max-preview-lines", type=int, default=DEFAULT_MAX_PREVIEW_LINES,
                    help="规则预览最大行数")
    pb.add_argument("--rebuild", action="store_true", help="强制重建")

    ps = sub.add_parser("stats", help="显示索引统计")
    ps.add_argument("--index", default=DEFAULT_INDEX_PATH)

    pt = sub.add_parser("sample", help="抽样表内容")
    pt.add_argument("--index", default=DEFAULT_INDEX_PATH)
    pt.add_argument("--table", required=True, help="表名")
    pt.add_argument("--limit", type=int, default=5, help="抽样条数")

    args = parser.parse_args(argv)
    if args.command == "build":
        res = build(args.asset_dir, args.out,
                    parse_allowlist(args.license_allowlist),
                    parse_allowlist(args.exclude_license),
                    args.max_preview_lines, args.rebuild)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.command == "stats":
        print(json.dumps(stats(args.index), ensure_ascii=False, indent=2))
    elif args.command == "sample":
        print(json.dumps(sample(args.index, args.table, args.limit),
                         ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
