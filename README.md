# poclib — agent 可直接接入的 POC 库

把本机能转成文本的 POC 全部合并、归一、查重后的单一索引。一条命令检索，两种接入方式：MCP server 或 Python/CLI。

**当前规模（2026-11-20 构建）**

| 指标 | 数量 |
|---|---|
| 总记录 | **13,592** |
| 完整模板（可直接执行） | 11,546 |
| 等价模板 / 仅元数据 | 58 / 1,988 |
| 带 CVE / CNVD | 3,863 / 190 条（唯一 CVE **2,930**，CNVD **119**） |
| 本地 CVE 知识库 | **2,915** 条（中文标题/描述/修复建议/CVSS/CWE，来自 Yakit） |
| 覆盖产品 | 1,272 |
| 带 FOFA 语法 | 4,583 |
| 同 id 多变体（保留不同 payload） | 1,953 |
| 来源合并记录（多源命中同一 POC） | 839 |
| 查重丢弃 | 1,191 |

来源：

- `D:\Work\poc-arsenal`（TscanPlus 3.5.7 全量：afrog 明文 + xray/nuclei 明文 + 内置内存解密模板 + 解密元数据）
- `allpoc.zip`（微信收到的 YAML 包，2,990 个文件，nuclei/xray 混排，国内 OA/CMS/设备为主）
- `D:\Tools\Yakit\yakit-projects\default-cve.db`（42.6 万条 CVE，取 POC 引用的 2,915 条做富化）

> 单条记录里 `source` 是多值的：afrog 和 allpoc 里同时存在同一 POC 时会被合并成一条，`source=["tscan-afrog","allpoc"]`。

---

## 布局

```
D:\Work\poclib\
  index\
    pocs.jsonl      # 13,592 行，每行一条，含完整 YAML 正文
    pocs.db         # SQLite：pocs + pocs_fts + cves + cves_fts，agent 主力入口
    cves.jsonl      # 2,915 条 CVE 知识（POC 引用到的）
    stats.json      # 统计
    dupes.jsonl     # 被丢弃的 1,191 条及理由
  raw\
    allpoc\         # 从 zip 安全解出的原始 YAML（2,990 个，目录按厂商）
  tools\
    build_poclib.py   # 全量重建（读 poc-arsenal + zip）
    pocq.py           # 检索 CLI
    poclib_mcp.py     # MCP stdio server
    poclib_client.py  # Python 轻客户端
    import_yakit_cve.py  # 从 Yakit default-cve.db 导入 CVE 知识并回填 cvss/cwe
  README.md
  dedup-report.md     # 查重规则、数字、验证
```

---

## 快速开始

```bash
cd D:/Work/poclib

# 规模
python tools/pocq.py stats

# 检索
python tools/pocq.py search "泛微 e-cology" --limit 10
python tools/pocq.py search --cve CVE-2021-44228
python tools/pocq.py search --product Nacos --content        # 只要可直接执行的
python tools/pocq.py search ruoyi --severity critical --json

# CVE 知识 + 相关 POC
python tools/pocq.py cve CVE-2024-36401

# 取单条（默认打印完整 YAML）
python tools/pocq.py get poc_58becba5b3b4
python tools/pocq.py get poc_58becba5b3b4 --no-body
python tools/pocq.py hint poc_58becba5b3b4                 # 给出执行方式

# 同 id 的多个 payload 变体
python tools/pocq.py variants jenkins-weak-password

# 指纹联动
python tools/pocq.py match --fingerprint 'app="用友U8CRM"'
python tools/pocq.py match --fingerprints recon/fingerprints.jsonl \
    --limit 8 --out recon/poc-candidates.jsonl

# 导出
python tools/pocq.py export --format yaml --where "cve LIKE '%2021%'" --out D:/tmp/fh
python tools/pocq.py export --format jsonl --out D:/tmp/all
```

## MCP 接入（Claude Code / 任意 MCP 客户端）

`.mcp.json` 或客户端配置：

```json
{
  "mcpServers": {
    "poclib": {
      "command": "python",
      "args": ["D:/Work/poclib/tools/poclib_mcp.py"]
    }
  }
}
```

工具：

| 工具 | 用途 |
|---|---|
| `poc_stats()` | 库规模与分布 |
| `poc_search(query?, product?, cve?, severity?, source?, format?, limit?, content_only?, include_body?)` | 检索；`content_only=true` 只回可执行模板 |
| `poc_get(key, include_body?)` | 按 uid/id 取单条，附 `run_hint` |
| `poc_variants(id)` | 同 id 全部变体 |
| `poc_match(fingerprints[], limit?, content_only?)` | 指纹 → 候选 POC 排序 |
| `cve_lookup(cve)` | 本地 CVE 知识（中文描述/修复/CVSS/CWE）+ 该 CVE 的 POC |

典型调用链：`poc_match(["app=\"泛微-EMobile\""])` → 取 uid → `poc_get(uid)` → 导出 YAML 给 nuclei，或按 `try_via` 交 TscanPlus `poc_scan`。

## Python 接入

```python
import sys; sys.path.insert(0, r"D:\Work\poclib\tools")
from poclib_client import PocLib

p = PocLib()
p.stats()
p.search("ruoyi", severity="critical", limit=5)
p.match('body="若依"')
p.get("poc_58becba5b3b4")          # 含 body
p.cve("CVE-2024-36401")
p.variants("jenkins-weak-password")
```

## 与 mind-pentest / TscanPlus 联动

- `pocq.py match --fingerprints recon/fingerprints.jsonl --out recon/poc-candidates.jsonl`
  与现有 `poc_search.py match` 输出字段兼容（`uid/id/name/severity/source/cve/paths/try_via`）。
- `try_via` 取值：`nuclei` / `xray` / `afrog` / `tscan_poc_scan` / `manual`。
  仅元数据的 1,987 条没有原始请求体，必须走 `poc_scan(poc_name=<id>)`。
- 想换根目录：`POC_LIB=D:\other` 后 `pocq.py` 会读同名 `index/pocs.db`（改 `pocq.py` 里的 `BASE` 或直接传 `PocLib(db=...)`）。

---

## 记录字段

`pocs.jsonl` 每行 / `pocs` 表每行：

| 字段 | 说明 |
|---|---|
| `uid` | 稳定主键 `poc_<12hex>`，检索结果用它取详情 |
| `id` | 原始模板 id（nuclei `id:` / afrog 目录名 / xray POC 名） |
| `name` | 展示名（多为中文） |
| `severity` | critical / high / medium / low / info / unknown |
| `content_level` | `template`（有完整 YAML）/ `template-equivalent` / `metadata` |
| `format` | nuclei / xray / afrog / go / meta / encrypted / equivalent |
| `source` | 多值：`tscan-builtin` / `tscan-afrog` / `tscan-xray` / `tscan-builtin-meta` / `tscan-builtin-catalog` / `allpoc` / `tscan-update-encrypted` |
| `cve` / `cnvd` / `cwe` / `cvss` | 归一后的编号与评分（cvss/cwe 由 Yakit CVE 库回填，3,000+ 条） |
| `tags` / `products` / `fofa` | 标签、产品词表命中、FOFA 语法 |
| `paths` / `methods` / `request_count` | 请求路径、方法、请求段数 |
| `description` / `reference` / `author` | 原文信息 |
| `try_via` | 建议执行通道 |
| `variant_group` / `variant_count` | 同 id 变体分组 |
| `body` | 完整 YAML 正文（仅 template） |

---

## 重建

```bash
python -m pip install pyyaml

# 只重建索引（读现有 raw/）
python tools/build_poclib.py

# 追加新包（会安全解压到 raw/<包名>/，跳过路径穿越与重复文件）
python tools/build_poclib.py --zip "C:/path/to/newpoc.zip"

# 额外目录
python tools/build_poclib.py --extra D:/Work/other-pocs

# 带 CVE 富化（构建后自动导入 Yakit 本地 CVE 库）
python tools/build_poclib.py --yakit-db "D:/Tools/Yakit/yakit-projects/default-cve.db"
# 或单独跑
python tools/import_yakit_cve.py
```

> `build_poclib.py` 会重建 `pocs.db`；重建后需再跑 `import_yakit_cve.py`（或带 `--yakit-db`）。
> `--zip` 解压时同名文件会跳过；包内容变了要先删 `raw/<包名>/` 再解。

TscanPlus 升级后：先按 `D:\Work\poc-arsenal\README.md` 重新提取（`poc_full=true` 全量加载 → 转储 → `extract_meta_json.py` → `build_index.py`），再跑本库重建。

## 边界

- 只做检索与编排，不发包、不利用；执行交给 nuclei/xray/afrog/TscanPlus，且仅限授权目标。
- `content_level != template` 且无正文的 2,041 条没有原始请求体，只能按 id 交给 TscanPlus。
- 支持 nuclei / xray / afrog 三种 YAML；Go 源码型 POC 只索引不解析。
- 去重按「同 id + 同请求投影」判定；同 id 不同 payload 会作为变体保留（`variant_group` 可一次取全）。

详见 `dedup-report.md`。
