#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pocq.py — poclib 检索 CLI（agent 与人都能用，零第三方依赖）

  python tools/pocq.py stats
  python tools/pocq.py search "泛微 e-cology" --severity critical --limit 10
  python tools/pocq.py search --cve CVE-2021-44228
  python tools/pocq.py search --product Nacos --content
  python tools/pocq.py get poc_1a2b3c4d5e6f --body
  python tools/pocq.py variants ruoyi-sqli
  python tools/pocq.py match --fingerprint 'app="用友U8CRM"'
  python tools/pocq.py match --fingerprints recon/fingerprints.jsonl --out recon/poc-candidates.jsonl
  python tools/pocq.py export --format jsonl --where "cve LIKE '%2021%'" --out D:/out
"""
import argparse
import json
import os
import re
import sqlite3
import sys
import unicodedata

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(BASE, "index", "pocs.db")
JSONL = os.path.join(BASE, "index", "pocs.jsonl")
SEV = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}


def conn():
    if not os.path.exists(DB):
        sys.exit(f"索引不存在：{DB}（先跑 tools/build_poclib.py）")
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    return c


def nfc(s):
    return unicodedata.normalize("NFKC", s or "")


SYN = {
    "sqli": ["sql", "\u6ce8\u5165"], "sql": ["sql", "\u6ce8\u5165"],
    "rce": ["rce", "\u547d\u4ee4\u6267\u884c", "\u4ee3\u7801\u6267\u884c", "\u8fdc\u7a0b\u4ee3\u7801"],
    "lfi": ["\u6587\u4ef6\u8bfb\u53d6", "\u4efb\u610f\u6587\u4ef6\u8bfb\u53d6", "lfi"], "fileread": ["\u6587\u4ef6\u8bfb\u53d6", "\u6587\u4ef6\u4e0b\u8f7d"],
    "upload": ["\u4e0a\u4f20", "upload"], "unauth": ["\u672a\u6388\u6743", "unauth"], "auth": ["\u8ba4\u8bc1", "auth", "\u672a\u6388\u6743"],
    "xss": ["xss"], "xxe": ["xxe"], "ssrf": ["ssrf"], "csrf": ["csrf"],
    "bypass": ["\u7ed5\u8fc7", "bypass"], "login": ["\u767b\u5f55", "login"], "deserial": ["\u53cd\u5e8f\u5217\u5316", "deserial"],
    "shell": ["shell", "\u547d\u4ee4\u6267\u884c"], "info": ["\u4fe1\u606f\u6cc4\u9732", "\u6cc4\u9732"],
}


def tokens(q):
    """\u67e5\u8be2\u5206\u8bcd \u2192 \u540c\u4e49\u8bcd\u7ec4\uff0c\u7ec4\u5185\u4efb\u4e00\u547d\u4e2d\u5373\u7b97\u5339\u914d\u3002"""
    q = nfc(q).lower()
    raw = re.findall(r"[a-z0-9][a-z0-9._/-]{1,}", q) + re.findall(r"[\u4e00-\u9fff]{1,8}", q)
    return [SYN.get(t, [t]) for t in raw]


def search(con, query=None, product=None, cve=None, severity=None, source=None,
           fmt=None, limit=20, offset=0, content_only=False, uid=None):
    sql = "SELECT * FROM pocs WHERE 1=1"
    args = []
    if uid:
        sql += " AND uid=?"
        args.append(uid)
    if cve:
        sql += " AND ((' '||cve||' ') LIKE ? OR (' '||cnvd||' ') LIKE ?)"
        args += [f"%{cve.upper()}%", f"%{cve.upper()}%"]
    if severity:
        sql += " AND severity=?"
        args.append(severity.lower())
    if source:
        sql += " AND source LIKE ?"
        args.append(f"%{source}%")
    if fmt:
        sql += " AND format=?"
        args.append(fmt)
    if content_only:
        sql += " AND content_level='template'"
    rows = [dict(r) for r in con.execute(sql, args)]

    if product:
        p = nfc(product).lower()
        rows = [r for r in rows if p in (r["products"] or "").lower() or p in (r["name"] or "").lower()
                or p in (r["id"] or "").lower()]

    if query:
        groups = tokens(query)
        need = len(groups) if len(groups) <= 3 else max(1, int(len(groups) * 0.8))
        scored = []
        for r in rows:
            blob = " ".join(str(r.get(k) or "") for k in
                            ("id", "name", "products", "tags", "description", "paths", "cve", "cnvd")).lower()
            name_l, prod_l, id_l = (r["name"] or "").lower(), (r["products"] or "").lower(), (r["id"] or "").lower()
            s = 0
            hit = 0
            for g in groups:
                if any(t in blob for t in g):
                    hit += 1
                    s += 3
                    if any(t in name_l for t in g):
                        s += 2
                    if any(t in prod_l for t in g):
                        s += 3
                    if any(t in id_l for t in g):
                        s += 2
            if hit and hit >= min(need, len(groups)):
                bonus = 6 if r["content_level"] == "template" else 0
                scored.append((s + SEV.get(r["severity"], 0) + bonus, r))
        scored.sort(key=lambda x: (-x[0], -(x[1]["request_count"] or 0)))
        rows = [r for _, r in scored]
    else:
        rows.sort(key=lambda r: (-SEV.get(r["severity"], 0),
                                 -(1 if r["content_level"] == "template" else 0),
                                 -(r["request_count"] or 0), r["name"]))
    return rows[offset:offset + limit], len(rows)


def fmt_row(r, width=110):
    sev = (r.get("severity") or "?")[:4].ljust(4)
    name = (r.get("name") or "")[:width]
    src = ",".join((r.get("source") or "").split(",")[:2])
    tail = f" [{r.get('uid','')}] {r.get('format','')}/{r.get('content_level','')} {src}"
    if r.get("cve"):
        tail += " " + str(r["cve"].split()[:2])
    return f"{sev} {name}{tail}"


# ---------------- 指纹匹配 ----------------
FP_PAT = re.compile(r'\b(app|product|title|body|header|banner|icp|domain|cert|cname|tech)\s*[=:]\s*"?([^",}\s]+(?:\s[^",}]*)?)"?', re.I)
STOP = {
    "target", "url", "host", "hostname", "http", "https", "www", "com", "cn", "net", "org",
    "example", "app", "product", "title", "body", "header", "banner", "fingerprint", "source",
    "name", "tech", "technologies", "technology", "server", "port", "ip", "domain", "cert",
    "icp", "cname", "unknown", "true", "false", "none", "null", "json",
}


def _nz(s):
    """比较用归一：小写并去掉空白/连字符/下划线。"""
    return re.sub(r"[\s\-_]+", "", (s or "").lower())


def parse_fp(text):
    """指纹行/JSON 对象 → (强指纹值, 其它 token)，常见格式都吃：
       app="用友U8CRM" / {"app": "泛微-EMobile"} / {"product":"Nacos","version":"2.2.0"}
    """
    raw = text or ""
    vals = []
    for m in FP_PAT.finditer(raw):
        v = m.group(2).strip().strip('"').strip()
        if v and v.lower() not in STOP:
            vals.append(v)
    rest = FP_PAT.sub(" ", raw)
    rest = re.sub(r'"[a-z_]+"\s*:', " ", rest, flags=re.I)
    rest = re.sub(r'[()"{}\[\]=:;,]|&&|\|\|', " ", rest)
    toks = []
    for t in re.split(r"[\s|]+", rest):
        t = t.strip('"/').replace(chr(92), '')
        if len(t) >= 3 and t.lower() not in STOP and not re.fullmatch(r"[\d.]+", t):
            toks.append(t)
    return vals, toks


def score_record(r, fp_vals, fp_toks):
    blob = _nz(" ".join(str(r.get(k) or "") for k in
                        ("name", "products", "id", "description", "fofa", "tags")))
    rel = 0
    for v in fp_vals:
        nv = _nz(v)
        if not nv:
            continue
        if nv in blob:
            rel += 40
        else:
            parts = [p for p in re.findall(r"[a-z]{2,}|[一-鿿]{2,}|[a-z]+\d+", nv) if len(p) >= 2]
            hit = sum(1 for p in parts if p in blob)
            if parts and hit:
                rel += int(30 * hit / len(parts))
    for t in fp_toks:
        nt = _nz(t)
        if nt and nt in blob:
            rel += 4
    if rel <= 0:
        return 0
    total = rel + SEV.get(r["severity"], 0) * 2
    if r["content_level"] == "template":
        total += 6
    total += min((r["request_count"] or 0), 5)
    if r["cve"]:
        total += 2
    return total



def match(con, fingerprint=None, fp_file=None, limit=8, content_only=False):
    if fp_file:
        items = []
        with open(fp_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    obj = {"fingerprint": line}
                items.append(obj)
    else:
        items = [{"fingerprint": fingerprint or ""}]

    sql = "SELECT * FROM pocs"
    if content_only:
        sql += " WHERE content_level='template'"
    rows = [dict(r) for r in con.execute(sql)]
    out = []
    for obj in items:
        text = obj.get("fingerprint") or obj.get("fofa") or obj.get("banner") or json.dumps(obj, ensure_ascii=False)
        vals, toks = parse_fp(text)
        scored = []
        for r in rows:
            s = score_record(r, vals, toks)
            if s > 0:
                scored.append((s, r))
        scored.sort(key=lambda x: (-x[0], -(x[1]["request_count"] or 0)))
        hit = [{**{k: r[k] for k in ("uid", "id", "name", "severity", "format", "content_level",
                                     "source", "cve", "cnvd", "paths", "methods", "try_via")},
                "score": s, "fingerprint": text[:200]} for s, r in scored[:limit]]
        out.append({"fingerprint": text[:200], "target": obj.get("target") or obj.get("url"), "candidates": hit})
    return out


# ---------------- 子命令 ----------------
def cmd_stats(a):
    con = conn()
    q = lambda s: con.execute(s).fetchone()[0]
    print(json.dumps({
        "records": q("SELECT COUNT(*) FROM pocs"),
        "templates": q("SELECT COUNT(*) FROM pocs WHERE content_level='template'"),
        "metadata_only": q("SELECT COUNT(*) FROM pocs WHERE content_level!='template' AND (body IS NULL OR body='')"),
        "with_cve": q("SELECT COUNT(*) FROM pocs WHERE cve!=''"),
        "with_cnvd": q("SELECT COUNT(*) FROM pocs WHERE cnvd!=''"),
        "by_severity": dict(con.execute("SELECT severity,COUNT(*) FROM pocs GROUP BY 1 ORDER BY 2 DESC")),
        "by_format": dict(con.execute("SELECT format,COUNT(*) FROM pocs GROUP BY 1 ORDER BY 2 DESC")),
        "db": DB, "db_size_mb": round(os.path.getsize(DB) / 1048576, 1),
    }, ensure_ascii=False, indent=1))


def cmd_search(a):
    con = conn()
    rows, total = search(con, a.query, a.product, a.cve, a.severity, a.source, a.format,
                         a.limit, a.offset, a.content)
    if a.json:
        print(json.dumps([{k: r[k] for k in r if k != "body"} for r in rows], ensure_ascii=False, indent=1))
        return
    for r in rows:
        print(fmt_row(r))
        if a.show_paths and r["paths"]:
            print("      paths:", ", ".join(r["paths"].split()[:4]))
    print(f"-- {len(rows)}/{total}", file=sys.stderr)


def cmd_get(a):
    con = conn()
    row = con.execute("SELECT * FROM pocs WHERE uid=? OR id=?", (a.key, a.key)).fetchone()
    if not row:
        rows = con.execute("SELECT * FROM pocs WHERE id LIKE ? OR name LIKE ? LIMIT 5",
                           (f"%{a.key}%", f"%{a.key}%")).fetchall()
        if not rows:
            sys.exit("未找到")
        if len(rows) > 1:
            for r in rows:
                print(fmt_row(dict(r)))
            sys.exit("多个匹配，请用 uid 指定")
        row = rows[0]
    r = dict(row)
    body = r.pop("body", "")
    print(json.dumps({k: v for k, v in r.items() if k != "body"}, ensure_ascii=False, indent=1))
    if a.body or not a.no_body:
        print("---- template ----")
        print(body or "(仅元数据，无原始模板；按 try_via 交由扫描器执行)")


def cmd_variants(a):
    con = conn()
    rows = con.execute("SELECT uid,id,name,severity,format,content_level,source,paths,request_count "
                       "FROM pocs WHERE lower(id)=lower(?) OR id LIKE ?",
                       (a.id, f"{a.id}%")).fetchall()
    for r in rows:
        print(fmt_row(dict(r)))
    print(f"-- {len(rows)} 个变体", file=sys.stderr)


def cmd_match(a):
    con = conn()
    res = match(con, a.fingerprint, a.fingerprints, a.limit, a.content)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            for item in res:
                for c in item["candidates"]:
                    f.write(json.dumps({**c, "target": item.get("target")}, ensure_ascii=False) + "\n")
        print(f"写入 {a.out}", file=sys.stderr)
        return
    for item in res:
        print(f"\n### {item['fingerprint']}")
        for c in item["candidates"]:
            print(f"  {c['score']:3d} {fmt_row(c)}")


def cmd_export(a):
    con = conn()
    sql = "SELECT * FROM pocs"
    if a.where:
        sql += " WHERE " + a.where
    rows = con.execute(sql).fetchall()
    os.makedirs(a.out, exist_ok=True)
    if a.format == "jsonl":
        with open(os.path.join(a.out, "pocs.jsonl"), "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(dict(r), ensure_ascii=False) + "\n")
    else:  # nuclei / yaml 目录
        n = 0
        for r in rows:
            if r["content_level"] != "template" or not r["body"]:
                continue
            fn = re.sub(r'[<>:"|?*\\/]', "_", (r["id"] or r["uid"]))[:100] + f"-{r['uid'][-6:]}.yaml"
            with open(os.path.join(a.out, fn), "w", encoding="utf-8") as f:
                f.write(r["body"])
            n += 1
        print(f"导出 {n} 个 YAML → {a.out}")


def cmd_jsonl_lookup(a):
    """按 try_via 给出执行建议：nuclei / xray / tscan poc_scan。"""
    con = conn()
    row = con.execute("SELECT uid,id,name,try_via,format,content_level,body FROM pocs WHERE uid=? OR id=?",
                      (a.key, a.key)).fetchone()
    if not row:
        sys.exit("未找到")
    r = dict(row)
    hints = []
    if r.get("body") and r["format"] in ("nuclei", "xray", "afrog"):
        hints.append(f'nuclei -u TARGET -t <pocq export 出的 yaml>')
    if r["try_via"] == "tscan_poc_scan" or r["content_level"] != "template":
        hints.append(f'调 TscanPlus MCP poc_scan(poc_name="{r["id"]}")')
    if r["format"] in ("xray", "afrog"):
        hints.append(f'{r["format"]} -t TARGET -p <poc 目录>')
    body = r.pop("body", "")
    print(json.dumps({**r, "run_hint": hints or ["manual"], "has_body": bool(body)}, ensure_ascii=False, indent=1))


def cmd_cve(a):
    con = conn()
    key = a.id.strip().upper()
    try:
        row = con.execute("SELECT * FROM cves WHERE cve=?", (key,)).fetchone()
    except sqlite3.OperationalError:
        sys.exit("cves 表不存在：先跑 tools/import_yakit_cve.py（或 build_poclib.py --yakit-db）")
    if not row:
        rows = con.execute("SELECT * FROM cves WHERE cve LIKE ? OR title_zh LIKE ? OR title LIKE ? LIMIT 5",
                           (f"%{key}%", f"%{a.id}%", f"%{a.id}%")).fetchall()
        if not rows:
            sys.exit("CVE 库中没有该编号（用 import_yakit_cve.py 导入）")
        if len(rows) > 1:
            for r in rows:
                print(f"{r['cve']}  [{r['severity']}]  {r['title_zh'] or r['title']}")
            sys.exit("多个匹配，请写完整 CVE 编号")
        row = rows[0]
    d = dict(row)
    d["refs"] = json.loads(d.get("refs") or "[]")
    rel = [dict(r) for r in con.execute(
        "SELECT uid,id,name,severity,format,content_level,source,try_via FROM pocs "
        "WHERE (' '||cve||' ') LIKE ? ORDER BY CASE content_level WHEN 'template' THEN 0 ELSE 1 END, severity DESC LIMIT 10",
        (f"%{d['cve']}%",))]
    if a.json:
        print(json.dumps({**d, "pocs": rel}, ensure_ascii=False, indent=1))
        return
    print(f"{d['cve']}  [{d['severity']}]  CVSS {d['cvss_score']} ({d['cvss_version']})  {d['cwe']}")
    print(f"{d['title_zh'] or d['title']}")
    if d["description_zh"]:
        print(f"\n{d['description_zh']}")
    elif d["description_en"]:
        print(f"\n{d['description_en']}")
    if d["solution"]:
        print(f"\n修复：{d['solution']}")
    if d["refs"]:
        print("\n参考：")
        for u in d["refs"][:5]:
            print("  " + u)
    print(f"\n相关 POC {len(rel)} 条：")
    for r in rel:
        print("  " + fmt_row(r))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("stats"); s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("search")
    s.add_argument("query", nargs="?")
    s.add_argument("--product"); s.add_argument("--cve"); s.add_argument("--severity")
    s.add_argument("--source"); s.add_argument("--format", dest="format")
    s.add_argument("--content", action="store_true", help="只看有完整模板的")
    s.add_argument("--limit", type=int, default=20); s.add_argument("--offset", type=int, default=0)
    s.add_argument("--json", action="store_true"); s.add_argument("--show-paths", action="store_true")
    s.set_defaults(fn=cmd_search)

    s = sub.add_parser("get")
    s.add_argument("key"); s.add_argument("--body", action="store_true"); s.add_argument("--no-body", action="store_true")
    s.set_defaults(fn=cmd_get)

    s = sub.add_parser("variants"); s.add_argument("id"); s.set_defaults(fn=cmd_variants)

    s = sub.add_parser("match")
    s.add_argument("--fingerprint"); s.add_argument("--fingerprints")
    s.add_argument("--limit", type=int, default=8); s.add_argument("--content", action="store_true")
    s.add_argument("--out"); s.set_defaults(fn=cmd_match)

    s = sub.add_parser("export")
    s.add_argument("--format", choices=["jsonl", "yaml"], default="jsonl")
    s.add_argument("--where"); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_export)

    s = sub.add_parser("hint"); s.add_argument("key"); s.set_defaults(fn=cmd_jsonl_lookup)

    s = sub.add_parser("cve")
    s.add_argument("id"); s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_cve)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
