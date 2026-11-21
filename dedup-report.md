# poclib 合并与查重报告

日期：2026-11-20
对象：本机全部可文本化的 POC + `allpoc.zip`
产物：`D:\Work\poclib`（13,592 条，全部可检索；11,546 条带完整模板）

## 1. 输入

| 来源 | 形态 | 原始数量 | 说明 |
|---|---|---|---|
| `D:\Work\poc-arsenal\index\pocs.jsonl` | 已解密的 TscanPlus 3.5.7 索引 | 11,789 | afrog 明文 1,640、xray/nuclei 明文 861、内置内存解密模板 7,237、解密元数据 1,988 等 |
| `allpoc.zip` | 微信收到的 YAML 包 | 2,994 个文件 → 2,979 条可解析 | 2,990 个 `.yaml` + 4 个 `.yml`，按厂商分目录，nuclei/xray 混排 |
| `Yakit default-cve.db` | SQLite CVE 库 | 425,873 → 取 POC 引用的 **2,915** | 中文标题/描述/修复建议/CVSS/CWE/vendor/product/references |
| 合计读入 | | **14,768** 条 POC + 2,915 条 CVE | |

`allpoc.zip` 自带大量重复：2,994 个文件里 2,921 个字节唯一；`jenkins-weak-password` 一个 id 有 14 份，`jenkins-async-people` 13 份，另有成片的 `xxx_1.yaml`、`xxx_1_1.yaml` 副本。

## 2. 归一化

统一 schema（字段表见 `README.md`），关键归一：

- **编号**：从 id、名称、描述、tags、reference、classification 抽 `CVE`/`CNVD` 并大写去重。
- **产品**：复用 poc-arsenal 的 `vocab.py` 别名表，1,272 个产品词。
- **FOFA**：从描述与 `info.metadata` 抽 `app="..."` 等语法。
- **请求面**：解析 nuclei `http[]`、xray `detail+rules`、afrog `rules.r0`，补扫原文方法行，得到 `paths/methods/request_count`。
- **正文**：完整 YAML 存进 `body`，agent 取一条即可直接跑。
- **修复**：解析失败时尝试 tab 缩进→空格、CRLF→LF（仅当修复后能解析才采用，标 `parse_error=repaired`）。

## 3. 查重（四层，由严到宽）

| 层 | 判据 | 丢弃 |
|---|---|---|
| L1 字节级 | 文件 `sha1` 相同 | **79** |
| L2 结构级 | YAML → 排序 JSON 的 `sha1`（忽略缩进/键序/注释/`digest`） | **146** |
| L3 身份级 | `(规范化 id, 请求投影)` 相同 | **926** |
| L4 名称级 | `(规范化名称, 请求投影)` 相同 | **24** |
| 补充 | 仅元数据记录并入同 id 的模板记录 | **1** |
| 无法解析 | YAML 损坏 / 非 mapping | **15** |
| 合计 | | **1,191** |

**请求投影** = `http[].{method,path,raw,headers,body}` / `rules` / `requests`，其中 `{{变量}}`→`{x}`、6 位以上数字→`{n}`、空白压平。

**关键设计：L3 不把「同 id」一律合并，而要求请求投影也相同。**
于是 `jenkins-weak-password` 的 14 份不同凭据 payload 收敛为 3 条变体，`jenkins-script` 因路径集不同保留 2 条；全库 **1,953 条记录 `variant_count > 1`**，用 `pocq.py variants <id>` 或 `variant_group` 一次取全。

反向合并同样生效：**839 条记录有 2 个以上来源**（如 `CVE-2021-22205`、`CVE-2017-12635` 在 TscanPlus 与 allpoc 各有一份，合并后 `source=["tscan-builtin","allpoc"]`，字段取并集）。

### 特殊处理：TscanPlus 加密 Update 件

`config/Pocs/Update/*.yaml` 在磁盘是密文。poc-arsenal 另外存了 10 个"解密等价件"，但其中若干只是同产品、不同 CVE 的模板（例如 `CVE-2024-29198` 的等价件正文是金和 OA 的 POC）。本库的处理是：

- 等价件 CVE 与记录 CVE 有交集 → 采用其 YAML 正文；
- 无交集 → 只保留解密元数据，`format=encrypted`、`try_via=tscan_poc_scan`；
- 用友 4 条本身只有 JSON 描述符 → `format=meta`。

结果：10 条 Update 记录全部可用，但不会把 A 漏洞的请求挂到 B 漏洞名下。

### 补充：CVE 知识层

`D:\Tools\Yakit\yakit-projects\default-cve.db` 是本地最完整的 CVE 元数据库（42.6 万条，含中文标题/描述/修复建议/CVSS/CWE/CPE/references）。处理：

- POC 索引共引用 **2,930** 个唯一 CVE，其中 **2,915** 条在本地库命中（99.5%），另 15 条是 2026 年新 CVE 或非 CVE 编号。
- 导入为 `cves` 表 + `cves_fts`，并回填 `pocs.cvss`（+2,968 条）与 `pocs.cwe`（+2,813 条）。
- 未做全量导入：42 万条描述体积过大，且与检索无关；需要时 `import_yakit_cve.py --all`。

## 4. 结果

| 指标 | 数量 |
|---|---|
| 总记录 | **13,592** |
| `content_level=template` | 11,546 |
| `template-equivalent` | 58 |
| `metadata` | 1,988 |
| 带正文 | 11,551 |
| 带 CVE / 唯一 CVE | 3,863 / **2,930** |
| 带 CNVD / 唯一 CNVD | 190 / 119 |
| 带 FOFA 语法 | 4,583 |
| 覆盖产品 | 1,272 |
| CVE 知识条目 | 2,915（中文标题/描述/修复/CVSS/CWE） |
| 仅来自 allpoc 的新增 | **1,826**（全部有正文） |

按来源（多源记录重复计入）：`tscan-builtin` 7,225、`allpoc` 2,659、`tscan-afrog` 1,636、`tscan-builtin-meta` 1,306、`tscan-xray` 860、`tscan-builtin-catalog` 735、`tscan-update-encrypted` 10。

按严重度：critical 3,604、high 6,312、medium 1,932、low 295、info 1,068、unknown 381。
按格式：nuclei 9,035、afrog 1,651、meta 1,987、xray 853、equivalent 57、go 7、encrypted 2。

**相对合并前净增**：11,789 → 13,592（+1,803 条），唯一 CVE 2,403 → 2,930（**+527**），产品长尾（国内 CMS、设备、行业系统）显著增加。

## 5. 验证

- `pocs.jsonl` 行数 = `pocs.db.pocs` = `pocs.db.pocs_fts` = **13,592**。
- 索引内 `sha1` 重复 **0**，结构哈希重复 **0**。
- 11,546 条 `template` 全部有 `body`；空正文只出现在元数据/密文记录。
- `cves` 2,915 条与 `cves_fts` 一致；`pocq.py cve CVE-2024-36401` 可返回中文描述、修复建议、CVSS 9.8、CWE-94/95 与 6 条相关 POC。
- 随机抽 300 条模板 `yaml.safe_load` 复验，失败 0 条。
- 全量复验仍失败的 8 条：7 条是 Go 源码 POC（本就非 YAML），1 条 xray 模板含未加引号的 `Accept: */*`（YAML 把 `*` 当别名），原文件本身非法，保留原样并用 `try_via` 指路。
- 抽样：
  - `CVE-2021-44228` → afrog 模板 + 2 条 TscanPlus 元数据，`get` 出完整 YAML；
  - `app="用友U8CRM"` → 上传/读取系列，`try_via=nuclei` 可导出执行；
  - `query=ruoyi` / `body="若依"` → Shiro 默认密钥、Druid 未授权；
  - `泛微-EMobile` → 内置模板 lang2sql 上传，正文完整。
- MCP server 端到端：`initialize` → `tools/list` → `poc_stats` / `poc_match` / `poc_search` 全部返回合法 JSON-RPC，中文 UTF-8 正常。

## 6. 已知边界

1. 1,988 条 `metadata` + 2 条密文记录没有原始请求体，只能按 id 交 TscanPlus `poc_scan`。
2. `allpoc.zip` 里 15 个损坏 YAML（制表符、引号未闭合、`*` 别名）未纳入索引，原件留在 `raw/allpoc`。
3. Go 源码型 POC（7 条）只索引元信息，不解析、不编译。
4. 上游 POC 的 `name` 字段偶有错标（例：afrog `CVE-2024-29198` 的 name 写成"金和OA-C6 …XXE"，请求实为 GeoServer TestWfsPost）。检索与指纹匹配同时用 id/products/paths，不只依赖名称。
5. 只做归一与检索，不发包、不利用；执行交给 nuclei/xray/afrog/TscanPlus，且限授权目标。
6. 输入清单记在 `index/sources.json`，不带参数重建会自动复用；新增包用 `--zip/--extra` 追加。全量重建约 1 分 50 秒。

## 7. 复现

```bash
cd D:/Work/poclib
python -m pip install pyyaml
python tools/build_poclib.py --zip "C:/Users/M1ndless/Documents/xwechat_files/wxid_rv7smha1wzjx22_dd39/msg/file/2026-11/allpoc.zip"
python tools/pocq.py stats
```
