# 项目约定：kylin-permission-audit

## 上下文预算（硬约束）

单次扫描产物的大小：`result.json` 1.5-2 MB、`report.html` 0.1-1 MB（历史产物最大 16 MB）；`baselines/kylin-permission-baseline.json` 约 100 KB。整文件读取这些文件会迅速耗尽上下文，是历史会话反复触发压缩的直接原因。

1. 禁止用 `Get-Content` / `cat` / `ReadAllText` 或 `json.load` 后整体打印来读取 `outputs/**`、`dist/**`、`*.json`、`*.html`、`report*.md`。
2. 查看扫描结果只用 `kylin-audit query`（源码运行时用 `python -m kylin_audit.cli query`）：
   - 概览：`--stats`
   - 明细：`--status` / `--checker` / `--match` 过滤，配 `--limit`（默认 50）
   - 单次输出控制在 200 行以内，需要更多用 `--offset` 分页
3. 查看源码：先用 `rg -n "<pattern>" <dir>` 定位，再按行号读 20-60 行；不要整文件读取。
4. 需要样本时先 `--limit 5`；需要结构时只打印顶层键或指定字段，不要 `print(整个对象)`。
5. 生成报告或摘要时在脚本内完成聚合，只把聚合结果（计数、TOP N、样例不超过 5 条）带回对话。
6. `result.full.json.gz`、`evidence.json.gz` 是 gzip 二进制，只供 `report` 或解压后定向查询使用，不要当作文本读取。
7. 项目内只保留 `AGENTS.md` 作为协作约束/状态入口；不新增 `TASK.md` 或 `HANDOFF.md`，临时交接内容并入本文件。
8. `outputs/`、`dist/` 已被 gitignore；提交时显式列出文件，禁止 `git add -A`。

## 测试主机与凭据（2026-11-27 实测）

四台参考主机统一使用 SSH 22 端口，只用于工具开发、只读采集和回归验证；不在目标机整改配置。

| 用途 | 地址 | 账号 | 实测系统 | Python | 连接状态 |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 参考 | `47.93.33.143` | `root` | Ubuntu 24.04.2 LTS，OpenSSH 9.6p1 | 3.12.3 | 已验证 |
| Kylin 桌面 | `10.60.112.65` | `root` | Kylin 桌面 V10 SP1，OpenSSH 8.2p1（kylin 定制） | 3.8.10 | 已验证 |
| Kylin 服务器 V11 | `10.60.112.55` | `root` | Kylin Advanced Server V11 (Swan25)，OpenSSH 9.6 | 3.11.6 | 已验证 |
| CentOS 参考 | `123.56.150.50` | `root` | CentOS Linux 8 (Core)，OpenSSH 8.0 | 3.6.8 | 已验证（仅公钥 `~/.ssh/ali.pem`） |

- 四台主机均为 x86_64，`/etc/os-release` 与上表一致；SSH 主机键指纹（ed25519）：
  `...143` = `SHA256:MZgXaCe8YZYynjnSehQ0LWAFdNUl1gEHwn66c8pJ2No`，
  `...65` = `SHA256:XjQvJ8dEmZawwuuRlvTVr/XIOSZ8lVTzN2G7o+nc3cM`，
  `...55` = `SHA256:j7VqPWUTsyMyY3rQiGlixGjXXM/MPPrJWrF529rMdOU`，
  `...50` = `SHA256:pDc0GFoy36jvGBbrO0k9Udggu/2+4xZkfA9LPY05ZHQ`（与 `known_hosts` 记录一致）。
- CentOS 只允许公钥（`publickey`/`gssapi-*`，口令认证已禁用），且仅 `root` + `~/.ssh/ali.pem` 可用，`admin` 账号未被该密钥授权。连接命令：
  `ssh -i "$env:USERPROFILE\.ssh\ali.pem" -o IdentitiesOnly=yes root@123.56.150.50`；不要用 `ssh-agent` 里的其他密钥试探，避免触发风控。
- CentOS 8 自带 Python 仅 3.6.8，而本项目 `requires-python >= 3.8`，现场 e2e 前需在该机启用 `python38`/`python39` module（AppStream 中有）；这属于服务器变更，先征得用户同意再执行。
- 明文口令不写入仓库、不提交 Git、不打印到日志。已验证主机的口令存放于本机 DPAPI 加密文件：
  `%USERPROFILE%\.codex\secrets\kylin-permission-audit\test-hosts.clixml`（键名 `ubuntu-47.93.33.143`、`kylin-desktop-10.60.112.65`、`kylin-server-v11-10.60.112.55`）。CentOS 走 `ali.pem` 公钥，不存口令。
- 该文件仅当前 Windows 用户可解密。使用示例（只写入当前进程环境变量，不输出口令）：
  `$h=(Import-Clixml "$HOME\.codex\secrets\kylin-permission-audit\test-hosts.clixml").hosts; $env:TARGET_PASS=[Net.NetworkCredential]::new('', $h['kylin-desktop-10.60.112.65'].password).Password`
- Ubuntu 口令按用户口述的大小写直连会认证失败，实际可用口令与口述存在大小写差异，一律以加密文件为准，不要再向用户索要。
- 新增或变更主机后先做连通性验证，再更新加密凭据文件；未验证的凭据不写入。

## 当前状态（2026-11-27）

- 最近功能提交：`PENDING feat: add polkit action inventory check`。
- 八类基线已全部纳入，`deferred_sheets: []`；基线版本 `2026.11.27`，148 条事实规则 + 55 条 content 规则（合计 203），JSON SHA256 `bc1f2a772517fdd190ea81b0a32534822b94a3e1150151a929e86eb1a090ecc4`。
- polkit `0044`：新增 `polkit_action_inventory`，以 32 条 action 授权规则引用的 ID 并集为已列入；未列入且 `allow_any` 为 `yes`/`auth_self`/`auth_self_keep` 的 action 聚合为一条 `NEED_REVIEW`（明细上限 20 条 + 总数），默认 `no`/`auth_admin` 的未列入项只计数。用于覆盖自研组件新增 action 默认放行的盲区。
- polkit 补充：`polkit-0043` 对“已在基线、但 0033-0042 未做权限校验”的规则文件执行属主、权限和符号链接链检查。
- 判定语义：已审批对象发生权限、能力、内容或执行链变化判 `FAIL`；未审批的 SUID/capability/systemd/cron 对象判 `NEED_REVIEW`；明确危险配置仍判 `FAIL`。高风险未审批 capability 在 `actual.review_priority` 标记为 `high`。
- systemd `root_service_whitelist` 只审批 `active`、`enabled_not_running`、`generated`；`installed_not_running` 不逐项产生 finding。cron 未列出的 root 入口改为 `NEED_REVIEW`；cron 文件权限、属主、执行链和环境变量问题仍按原逻辑处理。
- `pkaction` 兼容性：部分麒麟环境返回退出码 1，但 stdout 含完整可解析 action 数据；采集器以可解析结果为准，仅在没有有效 action 时记录 `COLLECT_ERROR`。
- 验证：`pytest` 325 passed；`validate-baseline` 通过。新 bundle 现场 e2e：Kylin V11 `PASS 5894 / STRICTER 84 / FAIL 12 / N/A 684 / NEED_REVIEW 132 / COLLECT_ERROR 0`（`polkit-0044`：363 个 action、56 个宽松未列入）；Kylin 桌面 `PASS 7927 / STRICTER 89 / FAIL 43 / N/A 628 / NEED_REVIEW 148 / COLLECT_ERROR 0`（`polkit-0044`：24 个，含 `cn.kylin.installer.self.action`、`cn.kylin.software.center.self.action`）。
- 桌面既有问题（非本轮引入）：`polkit-0018` FAIL（`udisks2.encrypted-unlock-system/active` 比基线宽松）；`polkit-0043` 有 4 个未入基线规则文件待确认。
- 产物：`dist\kylin-audit.tar.gz`（293823 bytes，SHA256 `7081E4FE69DCCAAFD701F7F5949717A87826C35B7724AB5EF282C1FF3BC9D55C`）。
- 待办：CentOS 8 需先补 Python≥3.8 才能跑 e2e（用户同意暂缓）；polkit 规则文件 SHA256 完整性需要“每台机器首次审批”的状态文件，暂不做；`.rules` 内容静态扫描噪声大，缓做；`systemd-0006` 不单列 `User=root` FAIL（与 0007 白名单重复）。
- 文档：项目内只保留 `AGENTS.md` 作为协作约束和状态入口，不新增 `TASK.md` / `HANDOFF.md`。
