#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""import_yakit_cve.py — 把 Yakit 本地 CVE 库并入 poclib，做离线 CVE 富化。

来源：D:\\Tools\\Yakit\\yakit-projects\\default-cve.db（cves 表，42 万+ 条，
      含中英文标题/描述/解决方案/CWE/CVSS/vendor/product/references）

默认只导入 poclib 里 POC 引用到的 CVE（约 2,930 条），并回填 pocs.cvss / pocs.cwe。
  python tools/import_yakit_cve.py
  python tools/import_yakit_cve.py --all          # 全量 42 万条（约 600MB，慎用）
  python tools/import_yakit_cve.py --db D:/Tools/Yakit/yakit-projects/default-cve.db
"""
import argparse
import json
import os
import re
import sqlite3
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(BASE, "index", "pocs.db")
OUT = os.path.join(BASE, "index", "cves.jsonl")
DEFAULT_YAKIT = r"D:\Tools\Yakit\yakit-projects\default-cve.db"
URL_RE = re.compile(r'"url"\s*:\s*"([^"]+)"')


def refs_of(blob):
    if not blob:
        return []
    s = blob.decode("utf-8", "replace") if isinstance(blob, bytes) else str(blob)
    return list(dict.fromkeys(URL_RE.findall(s)))[:10]


def clip(s, n=3000):
    s = s or ""
    return s if len(s) <= n else s[:n] + "…"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=DEFAULT_YAKIT)
    ap.add_argument("--all", action="store_true", help="导入全部 CVE，而不只是 POC 引用到的")
    args = ap.parse_args()
    if not os.path.isfile(args.db):
        sys.exit(f"找不到 Yakit CVE 库：{args.db}")

    con = sqlite3.connect(DB)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
    CREATE TABLE IF NOT EXISTS cves(
      cve TEXT PRIMARY KEY, title TEXT, title_zh TEXT, severity TEXT,
      cvss_score REAL, cvss_version TEXT, cvss_vector TEXT, cwe TEXT,
      vendor TEXT, product TEXT, description_zh TEXT, description_en TEXT,
      solution TEXT, published TEXT, refs TEXT
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
      cve UNINDEXED, title, title_zh, product, description_zh,
      tokenize='unicode61 remove_diacritics 2'
    );
    """)

    if args.all:
        ids = None
    else:
        ids = set()
        for (s,) in con.execute("SELECT cve FROM pocs WHERE cve!=''"):
            ids.update(x for x in s.split() if x.startswith("CVE-"))
        print(f"POC 引用 CVE：{len(ids)}")

    # 重跑时先清空，避免 FTS 重复
    con.execute("DELETE FROM cves_fts")
    con.commit()

    yak = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    q = ("SELECT cve,title,title_zh,severity,base_cvs_sv2_score,cvss_version,cvss_vector_string,"
         "cwe,vendor,product,description_main_zh,description_main,solution,published_date,"
         '"references" FROM cves')
    rows = []
    have = 0
    total = 0
    cur = yak.execute(q) if ids is None else yak.execute(q)
    for r in cur:
        total += 1
        cve = r[0]
        if ids is not None and cve not in ids:
            continue
        have += 1
        rows.append({
            "cve": cve, "title": clip(r[1], 300), "title_zh": clip(r[2], 300),
            "severity": (r[3] or "").lower(), "cvss_score": r[4],
            "cvss_version": r[5], "cvss_vector": r[6], "cwe": (r[7] or "").replace(" | ", ","),
            "vendor": clip(r[8], 300), "product": clip(r[9], 500),
            "description_zh": clip(r[10]), "description_en": clip(r[11]),
            "solution": clip(r[12], 1500), "published": (r[13] or "")[:10],
            "refs": refs_of(r[14]),
        })
        if len(rows) >= 5000:
            _flush(con, rows)
            rows = []
    if rows:
        _flush(con, rows)

    # 回填 POC 的 cvss / cwe
    filled_cvss = con.execute("""
        UPDATE pocs SET cvss=(SELECT cvss_score FROM cves WHERE cves.cve=pocs.cve)
        WHERE (cvss IS NULL OR cvss=0) AND cve!=''
          AND EXISTS(SELECT 1 FROM cves WHERE cves.cve=pocs.cve AND cvss_score IS NOT NULL)
    """).rowcount
    filled_cwe = con.execute("""
        UPDATE pocs SET cwe=(SELECT cwe FROM cves WHERE cves.cve=pocs.cve)
        WHERE (cwe IS NULL OR cwe='') AND cve!=''
          AND EXISTS(SELECT 1 FROM cves WHERE cves.cve=pocs.cve AND cwe!='')
    """).rowcount
    con.commit()

    n_cve = con.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    n_fts = con.execute("SELECT COUNT(*) FROM cves_fts").fetchone()[0]
    print(f"扫描 CVE {total}，导入 {have}，库内 {n_cve}（FTS {n_fts}）")
    print(f"回填 POC：cvss {filled_cvss} 条，cwe {filled_cwe} 条")

    with open(OUT, "w", encoding="utf-8") as f:
        cols = ["cve", "title", "title_zh", "severity", "cvss_score", "cvss_version", "cvss_vector",
                "cwe", "vendor", "product", "description_zh", "description_en", "solution",
                "published", "refs"]
        for r in con.execute(f"SELECT {','.join(cols)} FROM cves"):
            f.write(json.dumps(dict(zip(cols, r)), ensure_ascii=False) + "\n")
    print(f"写出 {OUT}")
    con.close()


def _flush(con, rows):
    con.executemany(
        "INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(r["cve"], r["title"], r["title_zh"], r["severity"], r["cvss_score"], r["cvss_version"],
          r["cvss_vector"], r["cwe"], r["vendor"], r["product"], r["description_zh"],
          r["description_en"], r["solution"], r["published"], json.dumps(r["refs"], ensure_ascii=False))
         for r in rows])
    con.executemany("INSERT INTO cves_fts VALUES (?,?,?,?,?)",
                    [(r["cve"], r["title"] or "", r["title_zh"] or "", r["product"] or "",
                      r["description_zh"] or r["description_en"] or "") for r in rows])
    con.commit()


if __name__ == "__main__":
    main()
