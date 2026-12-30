# Clean Directory Kit

[English](./README.md) | **简体中文**

**一套经过实测清洗的白帽 SaaS / 独立开发 / AI 目录数据集、100% 离线本地筛选与投递追踪器，以及零依赖 Python 存活与毒站劫持巡检工具。**

---

## 1,124 目录实测漏斗

在上线一款新 Web 产品前，独立开发者常常会花上好几天，对着过时的电子表格逐个提交目录——结果满是死链、被在线博彩劫持的过期域名，以及强迫挂链的徽章陷阱。本仓库将对全球 **1,124** 个 SaaS、创业、开发者及 AI 目录的实测审计结果，提炼为 **54** 个确认存活、免费且无强制徽章要求的核心目标。2026 年 12 月另行补充 **37** 个经独立复核的目录，并经闸门同步补充 **32** 个，合计 **123** 个：

| 阶段 | 数量 | 占比 | 实测结果 |
| --- | ---: | ---: | --- |
| **1. 实测目录总数** | `1,124` | `100.0%` | 全球 SaaS 评测门户、独立产品发布平台、AI 目录与开源导航清单 |
| **2. 列入黑名单并清除** | `333` | `29.6%` | 死链端点、垃圾采集站、镜像克隆站，以及 **22 个高危毒站域名** |
| **3. 存活候选池** | `791` | `70.4%` | 暴露 **75.1% 免费队列失联率**（`214/285` 未审核；Awesome PR 仅合并 `5/36`）以及 **70 个徽章陷阱** |
| **4. Tier-S 免费无徽章核心池** | `54` | `4.8%` | 精选纯净基线，划分为 Group A（SaaS 品牌实体）、Group B（独立开发与 GitHub 榜单）与 Group C（AI 目录） |
| **5. 独立复核增补** | `+37` | — | 筛选自另一份上游清单，不计入 1,124 审计漏斗，详见[数据来源](#数据来源) |
| **6. 闸门同步增补** | `+32` | — | 导入自维护者自有清单，且通过全部自动收录闸门，详见[数据来源](#数据来源) |

---

## 三步上手

```bash
git clone https://github.com/keokeo/clean-directory-kit.git
cd clean-directory-kit

# 1. 打开 100% 离线的交互式筛选与投递追踪器
open index.html

# 2. 运行零依赖的批量存活与毒站劫持巡检
python3 scripts/check_directories.py --input data/tier-s-clean.csv --workers 8 --timeout 10 --out report.json --markdown report.md

# 3. （可选）同时验证 GitHub 仓库归档状态及近 90 天提交活跃度
python3 scripts/check_directories.py --input data/tier-s-clean.csv --workers 8 --timeout 10 --check-github-activity --out report.json --markdown report.md
```

> 在 Linux 上请使用 `xdg-open index.html`，在 Windows 上请使用 `start index.html`。[`index.html`](./index.html) 强制启用了严格的离线内容安全策略（`connect-src 'none'`），零外部请求，使用 `localStorage` 本地持久化你的投递状态与备注，并支持导出防公式注入的安全 CSV 文件。

### CLI 参数说明

- `-h`、`--help` 与 `--version`：打印帮助或版本信息并退出。
- `-i`、`--input`：必填，接收单个 UTF-8 编码的 CSV（需包含 `url` 列）、JSON（字符串数组、包含 `url` 字段的对象数组，或包含 `items` 数组的对象）或 TXT 文件（每行一个 URL，自动忽略空行与 `#` 注释行）。仅支持 HTTP(S) URL，单文件上限为 2 MiB 且不超过 5,000 条记录。
- `--workers`：并发线程数，支持 1–64（默认 8）。`--timeout`：单次请求超时时间（秒），须为正数（默认 10）。
- `--check-github-activity`：开启 GitHub 仓库活跃度与归档检测。`--github-api-base`：自定义 GitHub API 端点（默认 `https://api.github.com`），须为带主机名的 HTTP 或 HTTPS 地址。设置 `GITHUB_TOKEN` 时强制要求使用 HTTPS（`localhost`、`127.0.0.1` 与 `::1` 除外），且重定向时不会转发该令牌。
- `--out` 输出 JSON 报告，`--markdown` 输出 Markdown 报告；两者须指定不同的文件路径。路径分隔符兼容正反斜杠，拒绝目录参数与尾部斜杠，CLI 不会遍历目录。

退出码 `0` 表示巡检通过，`1` 表示存在无效内容、死链或高危 URL，`2` 表示用法或文件错误。即使巡检发现问题，仍会正常生成报告。运行离线单元测试请执行 `python3 -m unittest discover`。

---

## 目录结构

```text
clean-directory-kit/
├── index.html                                # 单文件 100% 离线筛选与投递进度追踪器（<250 KB）
├── data/
│   ├── tier-s-clean.json                     # 123 个精选免费、无徽章目录（JSON 格式）
│   ├── tier-s-clean.csv                      # 完全一致的 123 行数据集（RFC-4180 CSV 格式）
│   └── sync-exclusions.csv                   # 复核后不予收录的域名及原因
├── scripts/
│   ├── check_directories.py                  # 零依赖 Python 3 存活、Cloudflare 防护与毒站巡检脚本
│   └── sync_from_master.py                   # 维护者工具：从私有 CSV 按闸门导入，并做泄漏检查
├── skills/
│   └── directory-liveness-audit/
│       └── SKILL.md                          # Agent Skill 指南（Claude Code、Codex、Cursor 等）
├── tests/
│   ├── test_cli.py                           # 巡检 CLI 与数据集离线单元测试
│   └── test_sync.py                          # 导入闸门与泄漏检查离线单元测试
├── README.md                                 # 英文文档（默认主页）
├── README.zh-CN.md                           # 简体中文文档
├── LICENSE                                   # MIT 许可证
└── .gitignore
```

> 正在使用 AI 编程助手？请参阅 [目录存活巡检 Agent Skill](./skills/directory-liveness-audit/SKILL.md)。

---

## 数据字段说明

[`data/tier-s-clean.json`](./data/tier-s-clean.json) 与 [`data/tier-s-clean.csv`](./data/tier-s-clean.csv) 共享完全一致的 12 字段结构，涵盖 123 条实测记录（Group A 28 条、Group B 51 条、Group C 44 条；79 条接受非 AI 产品，44 条仅收 AI 产品）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | 整数（`1`–`123`） | 稳定的行级唯一编号；新条目只追加在末尾，已保存的投递进度不会错位 |
| `name` | 字符串 | 官方目录或平台名称 |
| `url` | 字符串（`https://...`） | 唯一主页或仓库 URL |
| `submit_url` | 字符串（`https://...`） | 直接提交页、商家入驻页或 `CONTRIBUTING.md` 链接 |
| `group` | 枚举 | `"Group A"`（通用 SaaS 与品牌实体）、`"Group B"`（独立产品发布平台与活跃 GitHub 榜单）或 `"Group C"`（免费、无徽章 AI 目录） |
| `ref_dr` | 整数（`0`–`100`）或空 | 公开参考 Domain Rating（DR）快照；未测量时 JSON 为 null、CSV 留空（`55`–`91` 全部，及之后的部分条目） |
| `dr_tier` | 枚举 | `"DR 90+"`、`"DR 80-89"`、`"DR 70-79"`、`"DR 50-69"`、`"DR <50"` 或 `"unknown"` |
| `accepts_non_ai` | 布尔值 | Group A 与 Group B 为 `true`（欢迎非 AI 工具）；Group C 为 `false`（聚焦 AI 产品） |
| `no_badge_required` | 布尔值 | 本 Tier-S 纯净池全部 123 条记录均为 `true` |
| `link_type` | 枚举 | `"dofollow"`、`"nofollow"`、`"mixed"` 或 `"unknown"`。`55`–`91` 为抽样公开详情页实测到的 `rel`，不代表平台承诺；之后的条目未核实时记为 `"unknown"` |
| `review_speed` | 枚举 | `"fast"`、`"medium"`、`"slow"` 或 `"unknown"`。`55`–`91` 依次对应 3 天内、7 天内、更久、站点未说明；之后的条目沿用同一标准 |
| `notes` | 字符串 | 通用、实用的白帽提交建议 |

### 数据来源

- **`1`–`54`：** 来自最初的 1,124 个目录实测审计。
- **`55`–`91`：** 候选来自 [bluescorpio/seo-backlinks](https://github.com/bluescorpio/seo-backlinks) 的已验证平台清单，感谢其维护者。每一条都在 2026 年 12 月重新独立复核：首页与提交页经 `check_directories.py` 检测均为 `alive` 且无投毒特征，并逐一阅读提交页、扫描其链接到的定价、FAQ 与政策页面，确认站点写明了免费路径且不强制挂徽章或互链。未沿用上游的 DR 与 dofollow 说法。复核过程没有实际提交表单，因此收录结果与审核时长以各站点说明为准。
- **`92`–`123`：** 由 [`scripts/sync_from_master.py`](./scripts/sync_from_master.py) 从维护者自有的目录清单导入。只有同时满足以下条件才会收录：清单标明免费；首页与提交页检测均为 `alive`；站点自己的页面写明免费路径，且不强制挂徽章或反链，免费排队不超过 60 天。需要 JavaScript 或登录才能看到条款的页面不予收录。`ref_dr` 为该清单中的第三方快照，检查过程没有实际提交表单。

---

## 六类外链黑名单与 70 个徽章陷阱

从 1,124 个实测候选目录中清除 333 个域名的原因如下：

1. **161 个死链与废弃站点（48.3%）** — 返回 `404`/`410`/`5xx` 错误、SSL 证书过期，或 `/submit` 提交流程损坏。
2. **101 个无关垃圾与采集噪声站（30.3%）** — 偏离主题的自动化目录站，缺乏人工审核与真实访客。
3. **24 个重复镜像与薄内容克隆站（7.2%）** — 将同一份目录数据库换皮部署在一次性域名上。
4. **22 个高危毒站域名（6.6%）** — 包含 **14** 个克隆 PBN 链轮站，以及 **8** 个过期后被在线博彩、老虎机与体育赌博运营商劫持的原目录域名。
5. **18 个零 SEO 价值的纯查询采集页（5.4%）** — 自动生成的 WHOIS/统计查询页面，不具备真实的编辑发现价值。
6. **7 个严禁自荐推广的论坛社区网络（2.1%）** — 会迅速删除推广帖并在关联子社区执行全站封禁域名的大型论坛网络。

**警惕 70 个徽章陷阱目录：** 约有 70 个存活目录会将免费提交队列卡住 7–15 天，随后诱导开发者在首页或全站页脚嵌入 `dofollow` 推广徽章——或支付 `$14.99+` 的加急审核费。嵌入全站推广徽章会消耗自身域名权重去抬高第三方站点的 DR，同时面临搜索引擎链接操纵惩罚风险。

---

## 实测边界声明

- **时间点快照（2026 年 12 月）：** 目录域名归属、SSL 证书、免费队列政策与 GitHub 仓库归档状态会持续变动。每次正式启动发布前，请务必重新运行 [`scripts/check_directories.py`](./scripts/check_directories.py)（`python3 scripts/check_directories.py`）进行复检。
- **不承诺单目录排名提升：** 向纯净目录提交有助于建立品牌实体、拓展发现入口并构建安全的基础外链，但单个目录对 Google 搜索排名的具体提升未经独立量化，且因细分赛道与内容质量而异。
- **不包含纯付费目录：** 本工具包未采购或评测 `$99+` 的纯付费目录；数据集严格聚焦于真正免费、无强制徽章要求的白帽提交路径。

---

## 开源协议

MIT License — 详见 [LICENSE](./LICENSE)。
