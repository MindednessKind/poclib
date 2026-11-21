#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_poclib.py — 把本机全部可转文本的 POC 合并成一套可被 agent 调用的库。

输入
  --arsenal   已解密的 TscanPlus 索引（默认 D:\\Work\\poc-arsenal）
  --zip       allpoc.zip 之类的 nuclei/xray YAML 包（可多次传入）
  --extra     额外目录（可多次传入，递归收 .yaml/.yml/.json/.md）

输出
  index/pocs.jsonl   归一化记录，一行一条，含完整模板正文
  index/pocs.db      SQLite + FTS5，agent 直接查
  index/stats.json   统计
  index/dupes.jsonl  被判为重复而丢弃的记录（带理由与保留项 uid）
  raw/<source>/...   抽出的原始 YAML

去重顺序
  1. 规范化内容哈希（YAML safe_load → 排序 JSON）完全相同 → 丢
  2. (规范化 id, 请求签名) 相同 → 丢，来源并入保留项
  3. (规范化名称, 请求签名) 相同 → 丢
  保留项按完整性打分选：有 http/requests 段 > 请求数 > 描述长度 > 有无 CVE/matcher

用法
  python tools/build_poclib.py --zip "C:/.../allpoc.zip"
  python tools/build_poclib.py --arsenal D:/Work/poc-arsenal --zip ... --extra D:/Work/xxx
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import unicodedata
import zipfile
from collections import Counter, defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import yaml
except ImportError:
    sys.exit("需要 pyyaml: python -m pip install pyyaml")

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(BASE, "raw")
INDEX = os.path.join(BASE, "index")

DEFAULT_ARSENAL = os.environ.get("POC_ARSENAL", r"D:\Work\poc-arsenal")

CVE_RE = re.compile(r"CVE[-_ ]?(\d{4})[-_ ]?(\d{4,7})", re.I)
CNVD_RE = re.compile(r"CNVD[-_ ]?(\d{4})[-_ ]?(\d{4,8})", re.I)
SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
YAML_EXT = {".yaml", ".yml"}


def out(msg):
    try:
        print(msg, flush=True)
    except UnicodeEncodeError:
        print(msg.encode("utf-8", "replace").decode("utf-8", "replace"), flush=True)


def nfc(s):
    return unicodedata.normalize("NFKC", s or "")


def norm_id(s):
    """id 归一：小写 + 去掉 _1 / -2 这类副本后缀 + 只留字母数字中文。"""
    s = nfc(str(s or "")).lower()
    s = re.sub(r"(?:_\d+)+$", "", s)
    s = re.sub(r"[-_ ]?\d$", "", s) if re.search(r"[-_ ]\d$", s) else s
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", s)


def norm_name(s):
    s = nfc(str(s or "")).lower()
    s = re.sub(r"[-_ ]?c(?:ve|nvd)-\d{4}-\d{4,8}", "", s)
    s = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", s)
    return s


def norm_obj(o):
    if isinstance(o, dict):
        return {str(k): norm_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [norm_obj(x) for x in o]
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)


def canonical_hash(text):
    """结构级规范化哈希：忽略缩进、键序、注释、digest。"""
    try:
        d = yaml.safe_load(text)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    d.pop("digest", None)
    try:
        s = json.dumps(norm_obj(d), sort_keys=True, ensure_ascii=False)
    except Exception:
        return None
    return hashlib.sha1(s.encode("utf-8", "replace")).hexdigest()


REQ_RE = re.compile(r"\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)", re.I)
PATH_RE = re.compile(r"\{\{(?:BaseURL|RootURL|Hostname|Host)\}\}([^\s'\"]*)|(?:path|uri):\s*['\"]?([^\s'\"]+)")


def _norm_payload(o):
    """请求投影内的值规范化：换行/空白压平、变量与长数字占位。"""
    if isinstance(o, dict):
        return {str(k).lower(): _norm_payload(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_norm_payload(x) for x in o]
    s = str(o if o is not None else "")
    s = re.sub(r"\{\{[^}]*\}\}", "{x}", s)
    s = re.sub(r"\b\d{6,}\b", "{n}", s)
    s = re.sub(r"[ \t]+", " ", s)
    return s.strip()


def request_projection(d):
    """只保留真正决定「打什么」的字段：方法/路径/头/体/规则。"""
    if not isinstance(d, dict):
        return None
    out = {}
    http = d.get("http")
    if isinstance(http, list):
        blocks = []
        for b in http:
            if isinstance(b, dict):
                blocks.append({k: _norm_payload(b[k]) for k in
                               ("method", "path", "raw", "headers", "body") if b.get(k) is not None})
        if blocks:
            out["http"] = blocks
    for key in ("requests", "rules"):
        v = d.get(key)
        if v is not None:
            out[key] = _norm_payload(v)
    return out or None


def request_sig(d, text):
    """请求指纹：同一 id 下区分「不同 payload」，忽略注释/描述/排版。"""
    proj = request_projection(d)
    if proj:
        blob = json.dumps(proj, sort_keys=True, ensure_ascii=False)
    else:
        parts = []
        for m in REQ_RE.finditer(text or ""):
            u = re.sub(r"\{\{[^}]*\}\}", "{x}", m.group(1))
            parts.append(m.group(0).split()[0].upper() + " " + u)
        for m in PATH_RE.finditer(text or ""):
            parts.append(re.sub(r"\{\{[^}]*\}\}", "{x}", m.group(1) or m.group(2) or ""))
        blob = "|".join(sorted(set(p for p in parts if p)))
        blob = re.sub(r"\s+", "", blob)
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest() if blob else ""


def as_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[,;]", v) if x.strip()]
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [str(v)]


def uniq(seq):
    seen, res = set(), []
    for x in seq:
        k = str(x).lower().strip()
        if k and k not in seen:
            seen.add(k)
            res.append(x)
    return res


def extract_cves(*texts):
    out = []
    for t in texts:
        for m in CVE_RE.finditer(str(t or "")):
            out.append(f"CVE-{m.group(1)}-{m.group(2)}")
    return uniq(out)


def extract_cnvds(*texts):
    out = []
    for t in texts:
        for m in CNVD_RE.finditer(str(t or "")):
            out.append(f"CNVD-{m.group(1)}-{m.group(2)}")
    return uniq(out)


# ---------- 产品词表 ----------
try:
    sys.path.insert(0, os.path.join(DEFAULT_ARSENAL, "tools"))
    import vocab as _vocab  # noqa: E402

    ALIASES = _vocab.ALIASES
except Exception:  # 回退：至少保留国内高频
    ALIASES = {
        "Weaver": ["weaver", "泛微", "e-cology", "e-office", "e-mobile"],
        "Yonyou": ["yonyou", "用友", "u8cloud", "yonyou nc"],
        "Seeyon": ["seeyon", "致远"], "Tongda": ["tongda", "通达"],
        "Landray": ["landray", "蓝凌"], "Kingdee": ["kingdee", "金蝶"],
        "Wanhu": ["wanhu", "万户", "ezoffice"], "Jinher": ["jinher", "金和"],
        "FineReport": ["finereport", "帆软"], "RuoYi": ["ruoyi", "若依"],
        "JeecgBoot": ["jeecgboot", "jeecg"], "Shiro": ["shiro", "rememberme"],
        "Spring": ["spring"], "Nacos": ["nacos"], "Fastjson": ["fastjson"],
        "XXL-JOB": ["xxl-job", "xxljob"], "Zentao": ["zentao", "禅道"],
        "Discuz": ["discuz"], "DedeCMS": ["dedecms", "织梦"],
        "ThinkPHP": ["thinkphp"], "Jenkins": ["jenkins"], "Tomcat": ["tomcat"],
    }


def alias_hit(text, alias):
    a = (alias or "").lower().strip()
    if not a:
        return False
    if any(ord(c) > 127 for c in a):
        return a in text
    return re.search(r"(?<![a-z0-9])" + re.escape(a) + r"(?![a-z0-9])", text) is not None


def products_in(text):
    t = (text or "").lower()
    return [c for c, al in ALIASES.items() if alias_hit(t, c) or any(alias_hit(t, a) for a in al)]


# ---------- 解析 ----------
def d_from(text):
    if not text:
        return None
    try:
        d = yaml.safe_load(text)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def parse_text(text, fallback_id=""):
    """YAML 文本 → (dict, note)。容忍粘连文档。"""
    infos = [m.start() for m in re.finditer(r"(?m)^info:\s*$", text)]
    if len(infos) > 1:
        head = text[:infos[1]].rstrip() + "\n"
        try:
            d = yaml.safe_load(head)
            if isinstance(d, dict) and (d.get("id") or d.get("name")):
                return d, "splice-trimmed"
        except Exception:
            pass
    try:
        d = yaml.safe_load(text)
        if isinstance(d, dict):
            return d, ""
    except Exception as e:
        return None, "invalid_yaml:" + str(e)[:60]
    return None, "not_mapping"


FMT_TO_VIA = {"nuclei": "nuclei", "xray": "xray", "afrog": "afrog", "go": "manual",
              "meta": "tscan_poc_scan", "encrypted": "tscan_poc_scan", "equivalent": "nuclei"}


def try_via_of(fmt, level, body):
    if level != "template" or not body:
        return "tscan_poc_scan"
    return FMT_TO_VIA.get(fmt, "manual")


def repair_body(text, d):
    """解析失败时的无损修复：tab 缩进 → 空格、CRLF → LF。只在原解析失败时尝试。"""
    if isinstance(d, dict) or not text:
        return text, ""
    cands = []
    if "\t" in text:
        cands.append(re.sub(r"(?m)^[ \t]+", lambda m: m.group(0).replace("\t", "  "), text))
    if "\r" in text:
        cands.append(text.replace("\r\n", "\n").replace("\r", "\n"))
    if "\t" in text and "\r" in text:
        cands.append(cands[0].replace("\r\n", "\n").replace("\r", "\n"))
    for c in cands:
        fd = d_from(c)
        if isinstance(fd, dict) and (fd.get("id") or fd.get("name")):
            return c, "repaired"
    return text, ""


def build_record(path, rel, text, d, source, note=""):
    text, repair_note = repair_body(text, d)
    if repair_note:
        d = d_from(text) or d
        note = (note + ";" if note else "") + repair_note
    info = d.get("info") if isinstance(d.get("info"), dict) else {}
    detail = d.get("detail") if isinstance(d.get("detail"), dict) else {}
    name = info.get("name") or d.get("name") or os.path.splitext(os.path.basename(path))[0]
    pid = d.get("id") or d.get("template-id") or d.get("name") or os.path.splitext(os.path.basename(path))[0]
    tags = as_list(info.get("tags")) if info.get("tags") is not None else as_list(d.get("tags"))
    desc = str(info.get("description") or detail.get("description") or d.get("description") or "")
    refs = as_list(info.get("reference") or detail.get("references") or d.get("reference"))
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cvss = None
    for k in ("cvss-score", "cvss_score", "cvss"):
        v = classification.get(k) if classification else None
        if v is None and isinstance(d.get("cvss"), (int, float)):
            v = d.get("cvss")
        if isinstance(v, (int, float)):
            cvss = float(v)
            break
    cwe = as_list(classification.get("cwe-id") if classification else None) + as_list(d.get("cwe"))
    cves = extract_cves(pid, name, desc, " ".join(tags), " ".join(refs), " ".join(as_list(classification.get("cve-id"))))
    cnvds = extract_cnvds(pid, name, desc, rel)
    fofa = re.findall(r"(?:app|product|title|body|header|domain)\s*=\s*\"[^\"]+\"", desc)
    if not fofa and isinstance(d.get("metadata"), dict):
        fofa = [str(d["metadata"].get(k)) for k in ("fofa-query", "hunter-query", "fofa") if d["metadata"].get(k)]
    paths, methods = [], []
    for blk in (d.get("http") or []) if isinstance(d.get("http"), list) else []:
        if not isinstance(blk, dict):
            continue
        if blk.get("method"):
            methods.append(str(blk["method"]).upper())
        for p in as_list(blk.get("path")):
            paths.append(p)
        raw = blk.get("raw")
        if isinstance(raw, list):
            for r in raw:
                m = REQ_RE.search(str(r))
                if m:
                    methods.append(m.group(0).split()[0].upper())
                    paths.append(m.group(1))
    for m in REQ_RE.finditer(text):
        methods.append(m.group(0).split()[0].upper())
        paths.append(m.group(1))
    for m in re.finditer(r"(?m)^\s*(?:path|uri):\s*['\"]?([^\s'\"]+)", text):
        paths.append(m.group(1))
    cnt = 0
    for key in ("http", "requests"):
        if isinstance(d.get(key), list):
            cnt += len(d[key])
    if isinstance(d.get("rules"), dict):
        cnt = max(cnt, len(d["rules"]))
    sev = str(info.get("severity") or detail.get("severity") or d.get("severity") or "unknown").lower()
    sev = sev if sev in SEV_ORDER else "unknown"
    fmt = "nuclei"
    if isinstance(d.get("rules"), dict):
        fmt = "afrog" if d.get("rules", {}).get("r0") or "expression" in json.dumps(norm_obj(d.get("rules")))[:400] else "xray"
    elif d.get("detail"):
        fmt = "xray"
    elif "template-id" in d:
        fmt = "nuclei"
    prod_text = " ".join([str(pid), str(name), " ".join(tags), " ".join(fofa), rel, desc[:400]])
    products = products_in(prod_text)
    rec = {
        "id": str(pid),
        "name": str(name),
        "severity": sev,
        "format": fmt,
        "content_level": "template",
        "source": [source],
        "file": rel,
        "sha1": hashlib.sha1(text.encode("utf-8", "replace")).hexdigest(),
        "sha1_canon": canonical_hash(text) or "",
        "req_sig": request_sig(d, text),
        "cve": cves,
        "cnvd": cnvds,
        "cwe": uniq(cwe),
        "cvss": cvss,
        "tags": uniq(tags)[:40],
        "products": products,
        "fofa": uniq(fofa)[:10],
        "paths": uniq(paths)[:30],
        "methods": uniq(methods),
        "request_count": cnt,
        "description": desc[:2000],
        "reference": uniq(refs)[:20],
        "author": str(info.get("author") or detail.get("author") or ""),
        "parse_error": note,
        "bytes": len(text.encode("utf-8", "replace")),
        "try_via": try_via_of(fmt, "template", text),
        "body": text,
    }
    rec["search_text"] = " ".join([rec["id"], rec["name"], " ".join(rec["tags"]), " ".join(products),
                                   " ".join(rec["paths"]), rec["description"], rec["author"],
                                   " ".join(cves), " ".join(cnvds), " ".join(fofa), rel]).lower()
    return rec


def record_from_arsenal(row, arsenal_root):
    """把 poc-arsenal 的索引行升级为本库 schema，正文从原文件回读。"""
    rel_src = row.get("file") or ""
    body = ""
    p = os.path.join(arsenal_root, rel_src.replace("\\", "/")) if rel_src else ""
    # Update 下载件在磁盘是密文：只有解密等价件与本条 CVE 一致时才采用，否则只留元数据
    if row.get("source") == "update-encrypted":
        base = os.path.splitext(os.path.basename(rel_src))[0]
        dec_dir = os.path.join(arsenal_root, "raw", "tscan", "update_decrypted")
        row_cves = {c.upper() for c in (row.get("cve") or [])} | set(
            extract_cves(row.get("id"), row.get("name")))
        p = ""
        for ext in (".yaml", ".yml"):
            q = os.path.join(dec_dir, base + ext)
            if os.path.isfile(q):
                cand = open(q, "rb").read().decode("utf-8", "replace")
                if d_from(cand) and (set(extract_cves(cand)) & row_cves):
                    p = q
                break
        if not p:
            q = os.path.join(dec_dir, base + ".json")
            if os.path.isfile(q):
                p = q
    if p and os.path.isfile(p):
        try:
            body = open(p, "rb").read().decode("utf-8", "replace")
        except Exception:
            body = ""
    fmt = row.get("format") or "nuclei"
    level = row.get("content_level") or ("template" if body else "metadata")
    if row.get("source") == "update-encrypted" and not p:
        fmt, level = "encrypted", "metadata"
    if p.lower().endswith(".json"):
        fmt, level = "meta", "metadata"
    d = d_from(body)
    if body and fmt != "go":
        body, repair_note = repair_body(body, d)
        if repair_note:
            d = d_from(body) or d
    rec = {
        "id": row.get("id") or "",
        "name": row.get("name") or "",
        "severity": (row.get("severity") or "unknown").lower(),
        "format": fmt,
        "content_level": level,
        "source": [("tscan-" + (row.get("source") or "builtin"))],
        "file": "",
        "sha1": row.get("sha1") or "",
        "sha1_canon": canonical_hash(body) if body and fmt != "go" else "",
        "req_sig": request_sig(d_from(body), body) if body else "",
        "cve": uniq([c.upper() for c in (row.get("cve") or [])]),
        "cnvd": uniq([c.upper() for c in (row.get("cnvd") or [])]),
        "cwe": [],
        "cvss": None,
        "tags": uniq(row.get("tags") or [])[:40],
        "products": uniq(row.get("products") or []),
        "fofa": uniq(row.get("fofa") or [])[:10],
        "paths": uniq(row.get("paths") or [])[:30],
        "methods": uniq(row.get("methods") or []),
        "request_count": row.get("request_count") or 0,
        "description": row.get("description") or "",
        "reference": [],
        "author": row.get("author") or "",
        "parse_error": row.get("parse_error") or "",
        "bytes": row.get("bytes") or 0,
        "try_via": try_via_of(fmt, level, body),
        "body": body,
    }
    rec["search_text"] = (row.get("search_text") or " ".join(
        [rec["id"], rec["name"], " ".join(rec["tags"]), " ".join(rec["products"]),
         " ".join(rec["paths"]), rec["description"], " ".join(rec["cve"]), " ".join(rec["cnvd"])])).lower()
    return rec


def completeness(r):
    s = 0
    if r["content_level"] == "template":
        s += 100
    if r["body"]:
        s += 20
    s += min(r.get("request_count") or 0, 10) * 3
    s += min(len(r.get("description") or "") / 80, 15)
    if r.get("cve"):
        s += 8
    if "matchers" in (r.get("body") or ""):
        s += 10
    if r.get("severity") != "unknown":
        s += 2
    s += min((r.get("bytes") or 0) / 1500, 8)
    return s


def merge_into(keep, drop):
    keep["source"] = uniq(keep["source"] + drop["source"])
    for f in ("cve", "cnvd", "cwe", "tags", "products", "fofa", "paths", "methods", "reference"):
        keep[f] = uniq((keep.get(f) or []) + (drop.get(f) or []))
    keep["request_count"] = max(keep.get("request_count") or 0, drop.get("request_count") or 0)
    if len(drop.get("description") or "") > len(keep.get("description") or ""):
        keep["description"] = drop["description"]
    if not keep.get("cvss") and drop.get("cvss"):
        keep["cvss"] = drop["cvss"]
    if not keep.get("author") and drop.get("author"):
        keep["author"] = drop["author"]
    if not keep.get("body") and drop.get("body"):
        keep["body"] = drop["body"]
        keep["file"] = drop["file"]
        keep["content_level"] = drop["content_level"]
    keep["search_text"] = (keep["search_text"] + " " + drop.get("search_text", "")).lower()


def safe_extract_zip(zip_path, dest):
    os.makedirs(dest, exist_ok=True)
    kept, skipped = 0, []
    with zipfile.ZipFile(zip_path) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        tops = {i.filename.replace("\\", "/").split("/")[0] for i in infos
                if "/" in i.filename.replace("\\", "/")}
        strip = next(iter(tops)) if len(tops) == 1 else None
        for info in infos:
            name = info.filename.replace("\\", "/")
            if strip and name.startswith(strip + "/"):
                name = name[len(strip) + 1:]
            if name.startswith("/") or ".." in name.split("/"):
                skipped.append((info.filename, "unsafe-path"))
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in YAML_EXT:
                skipped.append((info.filename, "ext:" + ext))
                continue
            parts = [p for p in name.split("/") if p and p != "."]
            parts = [re.sub(r'[<>:"|?*]', "_", p) for p in parts]
            target = os.path.join(dest, *parts)
            if len(target) > 250:  # Windows MAX_PATH 余量
                target = os.path.join(dest, ("_long_" + hashlib.sha1(name.encode()).hexdigest()[:12] + ext))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.exists(target):
                skipped.append((info.filename, "exists"))
                continue
            with zf.open(info) as src, open(target, "wb") as dst:
                dst.write(src.read())
            kept += 1
    return kept, skipped


def iter_yaml(root):
    for r, _dirs, files in os.walk(root):
        for f in files:
            if os.path.splitext(f)[1].lower() in YAML_EXT:
                yield os.path.join(r, f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arsenal", default=DEFAULT_ARSENAL)
    ap.add_argument("--zip", action="append", default=[])
    ap.add_argument("--extra", action="append", default=[])
    ap.add_argument("--yakit-db", default=os.environ.get("YAKIT_CVE_DB", ""),
                    help="构建后导入 Yakit CVE 库做富化（default-cve.db 路径）")
    ap.add_argument("--rebuild-db-only", action="store_true")
    args = ap.parse_args()
    os.makedirs(INDEX, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)

    records = []
    dupes = []

    # 未显式给输入时，复用上次的 source 清单（index/sources.json）
    src_manifest = os.path.join(INDEX, "sources.json")
    if not args.zip and not args.extra and os.path.isfile(src_manifest):
        try:
            saved = json.load(open(src_manifest, encoding="utf-8"))
            args.zip = saved.get("zip") or []
            args.extra = saved.get("extra") or []
            out(f"[sources] 复用 {src_manifest}: zip={args.zip} extra={args.extra}")
        except Exception as e:
            out(f"[warn] 读取 sources.json 失败: {e}")

    # 1) poc-arsenal（TscanPlus 全量已解密索引）
    idx = os.path.join(args.arsenal, "index", "pocs.jsonl")
    if os.path.isfile(idx):
        n = 0
        with open(idx, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(record_from_arsenal(json.loads(line), args.arsenal))
                    n += 1
                except Exception as e:
                    out(f"[warn] arsenal row: {e}")
        out(f"[arsenal] {n} 条 ← {idx}")
    else:
        out(f"[warn] 未找到 {idx}")

    # 2) zip 包
    for z in args.zip:
        if not os.path.isfile(z):
            out(f"[warn] zip 不存在: {z}")
            continue
        tag = re.sub(r"[^a-z0-9]+", "-", os.path.splitext(os.path.basename(z))[0].lower()).strip("-") or "pkg"
        dest = os.path.join(RAW, tag)
        kept, skipped = safe_extract_zip(z, dest)
        out(f"[zip] {os.path.basename(z)} → raw/{tag}: {kept} YAML, 跳过 {len(skipped)}")
        n = 0
        for p in iter_yaml(dest):
            text = open(p, "rb").read().decode("utf-8", "replace")
            d, note = parse_text(text)
            if not d:
                dupes.append({"file": os.path.relpath(p, BASE), "reason": note, "id": ""})
                continue
            rel = os.path.relpath(p, BASE).replace("\\", "/")
            records.append(build_record(p, rel, text, d, tag, note))
            n += 1
        out(f"[zip] {os.path.basename(z)} 解析 {n} 条")

    # 3) 额外目录
    for ex in args.extra:
        if not os.path.isdir(ex):
            out(f"[warn] 目录不存在: {ex}")
            continue
        tag = re.sub(r"[^a-z0-9]+", "-", os.path.basename(ex.rstrip("/\\")).lower()).strip("-") or "extra"
        n = 0
        for p in iter_yaml(ex):
            text = open(p, "rb").read().decode("utf-8", "replace")
            d, note = parse_text(text)
            if not d:
                continue
            rel = os.path.relpath(p, BASE).replace("\\", "/")
            records.append(build_record(p, rel, text, d, tag, note))
            n += 1
        out(f"[extra] {ex}: {n} 条")

    out(f"[load] 原始记录 {len(records)}")

    # 先去重完全相同的字节内容（保留先出现者，来源/标签并进去）
    by_sha, no_sha = {}, []
    for r in records:
        h = r.get("sha1")
        if not h:
            no_sha.append(r)
        elif h in by_sha:
            merge_into(by_sha[h], r)
            dupes.append({"uid": by_sha[h]["sha1"][:12], "reason": "byte-identical",
                          "id": r["id"], "name": r["name"], "source": r["source"]})
        else:
            by_sha[h] = r
    records = list(by_sha.values()) + no_sha
    out(f"[dedup] 字节级后 {len(records)}")

    # 结构级去重：YAML 结构相同（只是排版/注释不同）→ 同一 POC
    by_canon = {}
    rest = []
    for r in records:
        h = r.get("sha1_canon")
        if not h:
            rest.append(r)
        elif h in by_canon:
            merge_into(by_canon[h], r)
            dupes.append({"uid": by_canon[h]["sha1"][:12], "reason": "canonical-identical",
                          "id": r["id"], "name": r["name"], "source": r["source"]})
        else:
            by_canon[h] = r
    records = list(by_canon.values()) + rest
    out(f"[dedup] 结构级后 {len(records)}")

    # 内容级 + 身份级去重
    def key_of(r, strict=True):
        ident = norm_id(r["id"]) if strict else norm_name(r["name"])
        if not ident:
            return ("", "", "")
        sig = r["req_sig"] or r["sha1_canon"] or r["sha1"] or ("nobody:" + norm_name(r["name"]))
        return (("id" if strict else "name"), ident, sig)

    records.sort(key=completeness, reverse=True)  # 完整度高的先进，自然成为保留项
    kept, seen, used_uids = [], {}, set()
    for r in records:
        hit, hit_strict = None, True
        for strict in (True, False):
            k = key_of(r, strict)
            if not k[1]:
                continue
            if k in seen:
                hit, hit_strict = seen[k], strict
                break
        if hit is not None:
            merge_into(hit, r)
            dupes.append({"uid": hit.get("uid") or hit["sha1"][:12],
                          "reason": "same-id+request" if hit_strict else "same-name+request",
                          "id": r["id"], "name": r["name"], "source": r["source"]})
            continue
        r["uid"] = "poc_" + (r["sha1_canon"] or r["sha1"] or hashlib.sha1(
            (r["id"] + r["name"] + r["source"][0]).encode()).hexdigest())[:12]
        base_uid, i = r["uid"], 1
        while r["uid"] in used_uids:
            i += 1
            r["uid"] = f"{base_uid}_{i}"
        used_uids.add(r["uid"])
        kept.append(r)
        for strict in (True, False):
            k = key_of(r, strict)
            if k[1]:
                seen.setdefault(k, r)
    records = kept

    # 元数据记录并入同 id 的模板记录（模板优先，元数据只做富化）
    tmpl_by_id = defaultdict(list)
    for r in records:
        if r["content_level"] == "template":
            tmpl_by_id[norm_id(r["id"])].append(r)
    final = []
    for r in records:
        if r["content_level"] != "template" and not r["body"]:
            cand = tmpl_by_id.get(norm_id(r["id"]))
            if cand:
                best = max(cand, key=completeness)
                merge_into(best, r)
                dupes.append({"uid": best["uid"], "reason": "meta-into-template",
                              "id": r["id"], "name": r["name"], "source": r["source"]})
                continue
        final.append(r)
    records = final

    # 变体分组：同 id 不同 payload 的保留项归到一组，agent 可以一次拿全
    groups = defaultdict(list)
    for r in records:
        r["variant_group"] = norm_id(r["id"]) or norm_name(r["name"])
        groups[r["variant_group"]].append(r)
    for g, rs in groups.items():
        if len(rs) > 1:
            for r in rs:
                r["variant_count"] = len(rs)
        else:
            rs[0]["variant_count"] = 1

    out(f"[dedup] 最终 {len(records)}，丢弃 {len(dupes)}")

    # 统计
    stats = {
        "records": len(records),
        "by_content_level": dict(Counter(r["content_level"] for r in records)),
        "by_severity": dict(Counter(r["severity"] for r in records)),
        "by_format": dict(Counter(r["format"] for r in records)),
        "by_source": dict(Counter(s for r in records for s in r["source"])),
        "with_template": sum(1 for r in records if r["content_level"] == "template"),
        "with_body": sum(1 for r in records if r["body"]),
        "with_cve": sum(1 for r in records if r["cve"]),
        "unique_cve": len({c for r in records for c in r["cve"]}),
        "with_cnvd": sum(1 for r in records if r["cnvd"]),
        "unique_cnvd": len({c for r in records for c in r["cnvd"]}),
        "with_fofa": sum(1 for r in records if r["fofa"]),
        "unique_products": len({p for r in records for p in r["products"]}),
        "with_paths": sum(1 for r in records if r["paths"]),
        "dupes_dropped": len(dupes),
        "dupes_by_reason": dict(Counter(d["reason"] for d in dupes)),
    }
    stats["by_source"] = dict(sorted(stats["by_source"].items(), key=lambda kv: -kv[1]))

    # 写 JSONL
    os.makedirs(INDEX, exist_ok=True)
    jl = os.path.join(INDEX, "pocs.jsonl")
    with open(jl, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(INDEX, "dupes.jsonl"), "w", encoding="utf-8") as f:
        for d in dupes:
            f.write(json.dumps(d, ensure_ascii=False) + "\n")
    with open(os.path.join(INDEX, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
    with open(src_manifest, "w", encoding="utf-8") as f:
        json.dump({"zip": args.zip, "extra": args.extra}, f, ensure_ascii=False, indent=1)

    # 写 SQLite
    db = os.path.join(INDEX, "pocs.db")
    if os.path.exists(db):
        os.remove(db)
    con = sqlite3.connect(db)
    con.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE pocs(
      uid TEXT PRIMARY KEY, id TEXT, name TEXT, severity TEXT, sev_rank INT,
      content_level TEXT, format TEXT, source TEXT, file TEXT, sha1 TEXT,
      cve TEXT, cnvd TEXT, cwe TEXT, cvss REAL, tags TEXT, products TEXT,
      fofa TEXT, paths TEXT, methods TEXT, request_count INT,
      description TEXT, reference TEXT, author TEXT, try_via TEXT,
      bytes INT, body TEXT
    );
    CREATE VIRTUAL TABLE pocs_fts USING fts5(
      uid UNINDEXED, id, name, products, tags, cve, paths, description,
      tokenize='unicode61 remove_diacritics 2'
    );
    """)
    rows, fts = [], []
    for r in records:
        rows.append((r["uid"], r["id"], r["name"], r["severity"], SEV_ORDER.get(r["severity"], 0),
                     r["content_level"], r["format"], ",".join(r["source"]), r["file"], r["sha1"],
                     " ".join(r["cve"]), " ".join(r["cnvd"]), " ".join(r["cwe"]), r["cvss"],
                     " ".join(r["tags"]), " ".join(r["products"]), " ".join(r["fofa"]),
                     " ".join(r["paths"]), " ".join(r["methods"]), r["request_count"],
                     r["description"], " ".join(r["reference"]), r["author"], r["try_via"],
                     r["bytes"], r["body"]))
        fts.append((r["uid"], r["id"], r["name"], " ".join(r["products"]), " ".join(r["tags"]),
                    " ".join(r["cve"] + r["cnvd"]), " ".join(r["paths"]), r["description"]))
    con.executemany("INSERT INTO pocs VALUES (%s)" % ",".join("?" * 26), rows)
    con.executemany("INSERT INTO pocs_fts VALUES (?,?,?,?,?,?,?,?)", fts)
    con.commit()
    con.close()

    out(f"[out] {jl}")
    out(f"[out] {db}")
    out(json.dumps(stats, ensure_ascii=False, indent=1))

    if args.yakit_db:
        import subprocess
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "import_yakit_cve.py")
        out(f"[cve] 导入 {args.yakit_db}")
        subprocess.run([sys.executable, script, "--db", args.yakit_db], check=False)


if __name__ == "__main__":
    main()
