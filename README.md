# node-check

免费公开节点收集 + 检测流水线，输出 `full-test.yaml`（测试订阅，不覆盖线上订阅）。

## 流程怎么运作
1. 手动触发（Actions 页 Run workflow；定时暂未开启，确认后再开）。
2. `scripts/collect.py` 只拉已批准的 GitHub 原始文件，只解析节点数据，不执行对方脚本、不采用对方 rules/dns/groups；只收加密协议，拒明文 http/socks5、无 TLS、伊朗/俄罗斯/中国/越南；去重、同后端入口保留 ≤5、每源上限 300。
3. 地区按节点服务器 IP 归属打标签（解析域名→IP→ip-api.com 批量查询），失败回退名称识别并标注来源；AI 组按标签只筛日本/新加坡/美国。
4. subs-check（固定版本 + checksum 校验）测活、测速、ChatGPT 解锁。
5. `scripts/build.py` 按固定模板生成 `full-test.yaml`（AI 组 url-test 20–30、视频组约 50、兜底约 50、手动组全部），校验顶层字段与 rules；异常（节点数 < 上版 50%、AI 组 <3、检测无产出）保留旧版并在摘要写明原因。
6. 结果提交回仓库，Actions 摘要只写数量统计，不打印节点服务器/UUID/密码。

## 怎么暂停
把仓库根目录 `PAUSED` 文件内容改成 `true` 并提交；之后每次运行开头检查到开关就立即退出、不更新订阅。改回 `false` 恢复。

## 怎么回退到上一个版本
每次成功生成前，旧版存为 `full-test.prev.yaml`。回退：把 `full-test.prev.yaml` 内容覆盖 `full-test.yaml` 并提交；或在 GitHub 历史里 revert 上一次 bot 提交。

## 各文件是干什么的
- `.github/workflows/node-check.yml`：工作流（手动触发、权限只有 contents: write）。
- `scripts/collect.py`：收集、过滤、IP 地区标签、来源评分。
- `scripts/build.py`：分组、生成、校验、回退、评分更新。
- `template.json`：固定 dns/rules/基础字段模板，抓取内容无权改动。
- `scores.json`：各来源拉取成功率、节点数、存活率、停用状态（连续 3 次存活率 <20% 自动停用）。
- `collect-report.json` / `build-report.json`：每轮统计报告（只有数量与失败原因）。
- `full-test.yaml` / `full-test.prev.yaml`：当前测试订阅 / 上一版备份。
- `PAUSED`：暂停开关。
