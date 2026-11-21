#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""poclib_mcp.py — 把 poclib 暴露成 MCP server（stdio，零依赖）

Claude Code / 任何 MCP 客户端配置：
  {
    "mcpServers": {
      "poclib": {
        "command": "python",
        "args": ["D:/Work/poclib/tools/poclib_mcp.py"]
      }
    }
  }

工具
  poc_stats()                         库规模与分布
  poc_search(query, product, cve, severity, source, format, limit, include_body)
  poc_get(uid|id, include_body)       取单条，默认带完整 YAML
  poc_variants(id)                    同 id 的全部变体（不同 payload）
  poc_match(fingerprints[])           FOFA/指纹 → 候选 POC 排序
"""
import json
import os
import sys
import traceback

# MCP stdio 必须是 UTF-8；Windows 默认 cp936 会毁掉中文
for _s in (sys.stdin, sys.stdout):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pocq  # noqa: E402

PROTOCOL = "2024-11-05"
SERVER = {"name": "poclib", "version": "1.0.0"}

TOOLS = [
    {
        "name": "poc_stats",
        "description": "POC 库概况：总条数、模板/元数据数量、CVE/CNVD 覆盖、按严重度与格式分布。",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "poc_search",
        "description": ("按关键词/产品/CVE 检索 POC。query 支持中英文（如 '泛微 e-cology'、'ruoyi sqli'）。"
                        "content_only=true 只返回带完整模板、可直接执行的条目。"),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "自由检索词"},
                "product": {"type": "string", "description": "产品名过滤，如 Nacos、用友"},
                "cve": {"type": "string", "description": "CVE/CNVD 编号"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "source": {"type": "string", "description": "来源过滤：allpoc / tscan-builtin / tscan-afrog / tscan-xray / tscan-builtin-meta"},
                "format": {"type": "string", "enum": ["nuclei", "xray", "afrog", "go", "meta", "encrypted", "equivalent"]},
                "limit": {"type": "integer", "default": 20},
                "offset": {"type": "integer", "default": 0},
                "content_only": {"type": "boolean", "default": False},
                "include_body": {"type": "boolean", "default": False, "description": "是否返回完整模板正文"},
            },
        },
    },
    {
        "name": "poc_get",
        "description": "按 uid 或 id 取单条 POC，默认返回完整 YAML 模板和执行方式（try_via）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "uid（poc_xxx）或 POC id"},
                "include_body": {"type": "boolean", "default": True},
            },
            "required": ["key"],
        },
    },
    {
        "name": "poc_variants",
        "description": "列出同一 id 下的所有变体（payload/路径不同而被保留的版本）。",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "poc_match",
        "description": ("指纹联动：输入 FOFA 语法（如 app=\"用友U8CRM\"）或产品名/版本串，"
                        "返回按匹配度排序的候选 POC，可直接用于 poc_scan / nuclei 执行。"),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fingerprints": {"type": "array", "items": {"type": "string"},
                                 "description": "一条或多条指纹，如 ['app=\"泛微-EMobile\"', 'Nacos 2.2.0']"},
                "limit": {"type": "integer", "default": 8},
                "content_only": {"type": "boolean", "default": True},
            },
            "required": ["fingerprints"],
        },
    },
    {
        "name": "cve_lookup",
        "description": ("查本地 CVE 知识库（来自 Yakit default-cve.db，含中文标题/描述/修复建议/"
                        "CWE/CVSS/产品），并列出该 CVE 的可用 POC。"),
        "inputSchema": {
            "type": "object",
            "properties": {"cve": {"type": "string", "description": "如 CVE-2024-36401"}},
            "required": ["cve"],
        },
    },
]

FIELDS = ("uid", "id", "name", "severity", "format", "content_level", "source", "cve", "cnvd",
          "cwe", "cvss", "tags", "products", "fofa", "paths", "methods", "request_count",
          "description", "reference", "author", "try_via", "variant_count")


def _slim(r, keep_body=False):
    out = {k: r.get(k) for k in FIELDS if k in r}
    for k in ("tags", "products", "cve", "cnvd", "paths", "methods", "reference"):
        if isinstance(out.get(k), str):
            out[k] = out[k].split() if out[k] else []
    if keep_body:
        out["body"] = r.get("body") or ""
    return out


def run_tool(name, args):
    con = pocq.conn()
    if name == "poc_stats":
        q = lambda s: con.execute(s).fetchone()[0]
        res = {
            "records": q("SELECT COUNT(*) FROM pocs"),
            "templates": q("SELECT COUNT(*) FROM pocs WHERE content_level='template'"),
            "metadata_only": q("SELECT COUNT(*) FROM pocs WHERE content_level!='template' AND (body IS NULL OR body='')"),
            "with_cve": q("SELECT COUNT(*) FROM pocs WHERE cve!=''"),
            "with_cnvd": q("SELECT COUNT(*) FROM pocs WHERE cnvd!=''"),
            "by_severity": dict(con.execute("SELECT severity,COUNT(*) FROM pocs GROUP BY 1 ORDER BY 2 DESC")),
            "by_format": dict(con.execute("SELECT format,COUNT(*) FROM pocs GROUP BY 1 ORDER BY 2 DESC")),
            "by_source": dict(con.execute("SELECT source,COUNT(*) FROM pocs GROUP BY 1 ORDER BY 2 DESC")),
        }
        try:
            res["cve_kb"] = q("SELECT COUNT(*) FROM cves")
        except Exception:
            res["cve_kb"] = 0
        return res

    if name == "poc_search":
        rows, total = pocq.search(con, args.get("query"), args.get("product"), args.get("cve"),
                                  args.get("severity"), args.get("source"), args.get("format"),
                                  int(args.get("limit", 20)), int(args.get("offset", 0)),
                                  bool(args.get("content_only")))
        return {"total": total, "returned": len(rows),
                "results": [_slim(r, bool(args.get("include_body"))) for r in rows]}

    if name == "poc_get":
        key = args["key"]
        row = con.execute("SELECT * FROM pocs WHERE uid=? OR id=?", (key, key)).fetchone()
        if not row:
            rows = con.execute("SELECT * FROM pocs WHERE id LIKE ? OR name LIKE ? LIMIT 5",
                               (f"%{key}%", f"%{key}%")).fetchall()
            if not rows:
                return {"error": f"未找到 {key}"}
            if len(rows) > 1:
                return {"ambiguous": True, "candidates": [_slim(dict(r)) for r in rows]}
            row = rows[0]
        r = dict(row)
        res = _slim(r, bool(args.get("include_body", True)))
        res["body"] = r.get("body") or ""
        hints = []
        if res["body"] and r.get("format") in ("nuclei", "xray", "afrog"):
            hints.append("nuclei -u TARGET -t <导出的 yaml>（或对应 xray/afrog 目录）")
        if r.get("try_via") == "tscan_poc_scan" or r.get("content_level") != "template":
            hints.append(f'调用 TscanPlus 的 poc_scan(poc_name="{r["id"]}")')
        res["run_hint"] = hints or ["manual"]
        return res

    if name == "poc_variants":
        rows = con.execute(
            "SELECT * FROM pocs WHERE lower(id)=lower(?) OR id LIKE ? ORDER BY request_count DESC",
            (args["id"], args["id"] + "%")).fetchall()
        return {"count": len(rows), "variants": [_slim(dict(r), False) for r in rows]}

    if name == "poc_match":
        fps = args.get("fingerprints") or []
        if isinstance(fps, str):
            fps = [fps]
        out = []
        for fp in fps:
            res = pocq.match(con, fingerprint=fp, limit=int(args.get("limit", 8)),
                             content_only=bool(args.get("content_only", True)))
            out.append(res[0])
        return {"fingerprints": len(fps), "results": out}

    if name == "cve_lookup":
        key = (args.get("cve") or "").strip().upper()
        try:
            row = con.execute("SELECT * FROM cves WHERE cve=?", (key,)).fetchone()
        except Exception:
            return {"error": "CVE 库未导入：先跑 tools/import_yakit_cve.py"}
        if not row:
            return {"error": f"CVE 库中没有 {key}（本地库仅含 POC 引用到的 2,915 条）"}
        d = dict(row)
        d["refs"] = json.loads(d.get("refs") or "[]")
        d["pocs"] = [{k: r[k] for k in ("uid", "id", "name", "severity", "format", "content_level",
                                        "source", "try_via")} for r in con.execute(
            "SELECT uid,id,name,severity,format,content_level,source,try_via FROM pocs "
            "WHERE (' '||cve||' ') LIKE ? ORDER BY CASE content_level WHEN 'template' THEN 0 ELSE 1 END, "
            "severity DESC LIMIT 10", (f"%{key}%",))]
        return d

    return {"error": f"unknown tool {name}"}


def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def reply(rid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    send(msg)


def handle(msg):
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        reply(rid, {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER,
            "instructions": "本地 POC 库：13k+ 条归一化 POC（含 TscanPlus 全量、allpoc 包），按指纹检索后交扫描器验证。",
        })
        return
    if method in ("notifications/initialized", "initialized"):
        return
    if method == "ping":
        reply(rid, {})
        return
    if method == "tools/list":
        reply(rid, {"tools": TOOLS})
        return
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            result = run_tool(name, args)
            reply(rid, {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=1)}],
                        "isError": bool(isinstance(result, dict) and result.get("error"))})
        except Exception as e:
            reply(rid, {"content": [{"type": "text", "text": f"{e}\n{traceback.format_exc(limit=2)}"}],
                        "isError": True})
        return
    if rid is not None:
        reply(rid, error={"code": -32601, "message": f"method not found: {method}"})


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if isinstance(msg, list):
            for m in msg:
                handle(m)
        else:
            handle(msg)


if __name__ == "__main__":
    main()
