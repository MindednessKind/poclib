#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""poclib_client.py — 给 Python 代码/agent 直接 import 的轻客户端。

  from poclib_client import PocLib
  p = PocLib()
  p.stats()
  p.search("泛微 e-cology", severity="critical", limit=5)
  p.match('app="用友U8CRM"')
  p.get("poc_1a2b3c4d5e6f")          # 带完整 YAML
  p.variants("ruoyi-sqli")
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pocq  # noqa: E402


class PocLib:
    def __init__(self, db=None):
        if db:
            pocq.DB = db
        self._con = None

    @property
    def con(self):
        if self._con is None:
            self._con = pocq.conn()
        return self._con

    def stats(self):
        c = self.con
        q = lambda s: c.execute(s).fetchone()[0]
        return {
            "records": q("SELECT COUNT(*) FROM pocs"),
            "templates": q("SELECT COUNT(*) FROM pocs WHERE content_level='template'"),
            "with_cve": q("SELECT COUNT(*) FROM pocs WHERE cve!=''"),
            "with_cnvd": q("SELECT COUNT(*) FROM pocs WHERE cnvd!=''"),
        }

    def search(self, query=None, product=None, cve=None, severity=None, source=None,
               fmt=None, limit=20, offset=0, content_only=False, body=False):
        rows, total = pocq.search(self.con, query, product, cve, severity, source, fmt,
                                  limit, offset, content_only)
        out = []
        for r in rows:
            r = dict(r)
            if not body:
                r.pop("body", None)
            out.append(r)
        return {"total": total, "results": out}

    def get(self, key, body=True):
        row = self.con.execute("SELECT * FROM pocs WHERE uid=? OR id=?", (key, key)).fetchone()
        if not row:
            return None
        r = dict(row)
        if not body:
            r.pop("body", None)
        return r

    def variants(self, pid):
        rows = self.con.execute(
            "SELECT uid,id,name,severity,content_level,source,paths,request_count "
            "FROM pocs WHERE lower(id)=lower(?) OR id LIKE ?", (pid, pid + "%")).fetchall()
        return [dict(r) for r in rows]

    def match(self, fingerprint, limit=8, content_only=True):
        return pocq.match(self.con, fingerprint=fingerprint, limit=limit,
                          content_only=content_only)[0]

    def cve(self, cve_id):
        """本地 CVE 知识库查询 + 关联 POC。"""
        import json as _json
        cve_id = (cve_id or "").strip().upper()
        row = self.con.execute("SELECT * FROM cves WHERE cve=?", (cve_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["refs"] = _json.loads(d.get("refs") or "[]")
        d["pocs"] = [dict(r) for r in self.con.execute(
            "SELECT uid,id,name,severity,content_level,source,try_via FROM pocs "
            "WHERE (' '||cve||' ') LIKE ? LIMIT 10", (f"%{cve_id}%",))]
        return d

    def close(self):
        if self._con:
            self._con.close()
            self._con = None
