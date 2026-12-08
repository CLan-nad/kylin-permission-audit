# AGENTS.md — kylin-permission-audit

## 入口与边界

- 本文件是项目唯一协作入口；不新增 `TASK.md`、`HANDOFF.md`。新会话先读本文件，不要要求用户复述历史。
- 项目目标：审计 Linux 权限、SUID/SGID、capabilities、设备节点、systemd、cron、polkit 基线，生成 JSON/HTML 报告。
- 只做工具开发、只读采集和测试；不整改目标服务器。服务器变更须经用户明确同意。
- 当前阶段：八类基线、跨发行版兼容修复、四机回归均已完成；没有新需求时不要重复扫描或重做历史验证。
- 最简入口：`sudo python3 main.py` 在当前目录执行本地自动扫描，报告默认写到 `/root/kylin-audit-run`；依赖由 `vendor/runtime-deps.zip` 提供，目标机（Python 3.8+）不需要 pip 或联网。

## 上下文硬约束

- `outputs/**`、`dist/**`、`*.json`、`*.html` 禁止整文件读取或整体打印；扫描结果只用 `query`。
- 查看结果：`query --result <run>\result.json --stats`；明细加 `--status`/`--checker`/`--match`，配 `--limit`（不超过 200 行）。
- `result.json` 明细默认不含 PASS；某路径查询为 0 行即表示无 FAIL/NEED_REVIEW 等异常。
- 源码先用 `rg -n "<pattern>" <dir>` 定位，再读 20-60 行；不整文件读取。
- 统计/差异在脚本内聚合，只输出计数、TOP N 和少量样本；`*.json.gz` 只定向解压查询。
- `outputs/`、`dist/` 已 gitignore；提交显式列文件，禁止 `git add -A`；不 reset/revert 他人改动。

## 常用命令

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe main.py --help
.\.venv\Scripts\python.exe main.py validate-baseline
.\.venv\Scripts\python.exe scripts\sync_baseline_workbook.py --check
.\.venv\Scripts\python.exe -m kylin_audit.cli query --result outputs\<run>\result.json --stats
.\.venv\Scripts\python.exe -m kylin_audit.cli scan --host <ip> --user root --profile auto --output-dir outputs\<name>
.\.venv\Scripts\python.exe scripts\build_bundle.py
```

密码主机先将 Clixml 中的口令写入 `KYLIN_AUDIT_PASSWORD`（只写当前进程环境变量）；CentOS 使用 `--ssh-key "$HOME\.ssh\ali.pem"`。

## 测试机

| 用途 | 地址 | 系统 / Python | 凭据 |
| --- | --- | --- | --- |
| Ubuntu 参考 | `47.93.33.143` | Ubuntu 24.04 / 3.12 | Clixml `ubuntu-47.93.33.143` |
| Kylin 桌面 | `10.60.112.65` | Kylin V10 SP1 / 3.8 | Clixml `kylin-desktop-10.60.112.65` |
| Kylin 服务器 | `10.60.112.55` | Kylin V11 Swan25 / 3.11 | Clixml `kylin-server-v11-10.60.112.55` |
| CentOS 参考 | `123.56.150.50` | CentOS 8 / 3.6 | 仅公钥 `~/.ssh/ali.pem` |

- 凭据文件：`%USERPROFILE%\.codex\secrets\kylin-permission-audit\test-hosts.clixml`；不打印、不提交明文口令。
- Ubuntu 口令以 Clixml 为准，不再索要。CentOS 仅允许 `root` + `ali.pem`。
- CentOS 远程采集兼容 Python 3.6；本机安装 bundle 仍需 Python≥3.8，启用 AppStream module 需用户同意。

## 当前实现

- 基线 `2026.12.08`：201 条事实规则 + 58 条 content 规则 = 259 条，`deferred_sheets: []`；SHA256 `6585200893339c9295f4aad424c0b93b6018835c893321c3bfcc36c7c404c0db`。参考线为 `common`/`ubuntu`/`centos`/`kylin`，`ubuntu` 与 `centos` 代表上游参考机，`kylin` 存放仅在麒麟镜像核实过的组件。
- 基线表同步：`baselines/kylin-permission-baseline.xlsx` 是人工阅读版，末尾 `规则索引` 工作表由 JSON 生成、禁止手改；改 JSON 或人工表后运行 `scripts/sync_baseline_workbook.py --write`，`pytest` 会校验每条规则的 `source.sheet/row` 锚点和索引一致。
- 判定：已审批对象变化判 `FAIL`；未审批的 SUID/capability/systemd/cron 对象判 `NEED_REVIEW`；明确危险配置仍判 `FAIL`。
- 白名单准入（SUID/SGID、capabilities）：条目必须精确到路径 + 属主 + 属组 + 权限位/权能，且能由包管理器归属到具体软件包、`dpkg -V`/`rpm -V` 无输出；禁止按目录、包名、前缀通配。`kylin` 参考线恒定并入这两类检查，但只在路径与属性全等时生效，非麒麟主机不受影响。第三方商业组件（如 `qaxbrowser`、`vmware-user-suid-wrapper`）与来源不明的文件不入基线，保留潜在风险交人工确认。白名单只校验元数据，文件内容被原地替换检测不到。
- 设备节点：没有匹配基线规则的节点不产生判定（无基线即无偏离）；只有能被非 root 写入（other 可写、属组可写且属组非 root、属主可写且属主非 root）的未纳管节点才报“未纳入基线”，基线列显示“未纳入基线”，不进门禁；`exclude_paths` 显式排除的节点（如 `/dev/fuse`）保持静默。
- 门禁：`gate --result ...` 输出二值 PASS/FAIL，策略 `direct-privilege-v6`；拦截范围是“设备/路径存在、实际权限明确、可访问主体明确”的明确安全缺陷，不再要求先复现提权。DAC/systemd 用账号上下文判断属主/属组，属主为 sudo/wheel 普通登录账号时不得豁免写路径，systemd 仅 root service，`systemd-0004` 仅 `EnvironmentFile`；polkit 默认授权规则按实际值 `yes`/`auth_self`/`auth_self_keep` 判 FAIL，`polkit-0045` 另按已验证的“宽松授权 + 通用命令 exec.path + 无 argv 注解”模式拦截；设备节点按路径白名单仅拦 `/dev/vhost-net` 与数字 `/dev/vfio/<group>`（other 可写，或组/属主可写且主体含普通交互账号），显式排除控制节点 `/dev/vfio/vfio`；capabilities 仅当可执行文件属于通用命令集合且带任意文件权能时拦截（如 `/usr/bin/find` + `cap_dac_override`），专用助手、非可执行文件和备份仓库对象不拦；共享库（`*.so` 及版本化变体）即使可写也不入门禁，因为写权限本身不能证明特权进程会加载该库。
- DAC 降噪：共享库（`*.so` 及版本化变体）保留属主/属组/权限事实，但最终宽松偏离由 `FAIL` 降为 `NEED_REVIEW`，不入门禁；符号链接目标若由同一规则覆盖则去重；`root:root` 的仅组写位不视为普通用户新增写路径；`group_policy=no_write` 下只读属组差异不再报 `STRICTER`。
- systemd：`0001-0006` 逐 service；同规则下无意义 N/A 聚合为一条规则级 N/A，`path_missing` 仅记为不可判定而不报 `NEED_REVIEW`；`0006` 仅对非 root 服务（含 `DynamicUser`）的能力判 `NEED_REVIEW`，高风险能力显示为“潜在风险”，root 服务能力仅记录、不单独产生异常；`0007` 只核对 `active`/`enabled_not_running`/`generated` 的 root service，未审批项聚合为一条 `NEED_REVIEW`（前 30 个明细），白名单现为 181 个精确 canonical unit（含 Kylin/UKUI、KySec、kysdk、VMware 和基础系统服务），仅审批服务存在，内容仍由 `0001-0006` 检查；DAC 已审批路径不重复报错；发行版静态 unit 按精确名称排除。
- cron：未列出的 root 入口判 `NEED_REVIEW`；权限、属主、执行链和环境变量仍按原逻辑。
- polkit：`0043` 盘点规则文件；`0044` 将每个“未列入基线且 `allow_any=yes`”的 action 单独列为 `NEED_REVIEW`，不再输出聚合示例，`auth_self`/`auth_self_keep` 仅计数；`0045` 采集 policy XML 中的 `exec.path`/`exec.argv`，只对“宽松授权 + 通用命令 + 无 argv 注解”判 FAIL 并纳入门禁，且 `0045` 命中的 action 从 `0044` 排除；`pkaction` 返回码 1 但 stdout 可解析不算采集失败，policy XML 解析失败记 `COLLECT_ERROR`。
- 已完成兼容：cron `shlex`、systemd 相对 `WorkingDirectory`、DAC/systemd 去重、设备组权限语义、`ssh-agent` 组别名、Python 3.6 采集。
- 报告：HTML“基线”列按行显示属主/权限、规则要求、组件、审批值和期望值，不再显示“范围：全部 service”或用分号拼接；systemd 目录规则显式列出 `RuntimeDirectory`、`StateDirectory`、`CacheDirectory`、`LogsDirectory`、`ReadWritePaths`，仅显示命中字段对应要求，`UMask` 独立显示；实测列只列事实，风险说明仅保留在“影响”列；规则判定说明不得复用为影响文案，内容规则可用 `params.impact` 提供独立影响描述；`RUN+=external` 与 `IMPORT{program}=external` 使用同一外部程序检查，后者不得以属性导入风险替代 root 执行风险。
- 报告标题使用 `/etc/os-release` 的 `VERSION` 字段生成版本段；报告顶部显示二值门禁（PASS 绿 / FAIL 红），阻断项使用与风险明细一致的 `Rxx-xx` 索引；头部仅保留扫描时间；统计图展示通过、门禁阻断、风险提示、其他核查记录和采集异常；风险项聚合为 Rxx 组：SUID/SGID 与 capabilities 按检查类别聚合（白名单按文件逐条，按规则分组只会碎片化），其余按规则聚合，组标题显示“检查器分类 · 规则编号 一句话说明”；规则编号继续保留用于内部映射，无规则 ID 的组显示“未纳入基线”或“采集异常”；采集异常栏目即使为 0 也固定显示。
- 账号上下文：仅将 UID≥1000 且可登录的账号判为普通交互用户；nologin 系统账号归入服务账号，供 DAC/systemd 门禁判断属主、属组。
- 报告状态标签：`NEED_REVIEW` 显示为“潜在风险”（原名“需复核”），`NOT_APPLICABLE` 显示为“未涉及”（原名“不适用”）；采集/判定文案统一用“需确认来源”，报告里不再出现“需复核”字样。
- 验证：`pytest` 467 passed，`validate-baseline` 通过；systemd 降噪提交 `f7ad6f8`，能力口径与报告文案提交 `af08797`。2026-12-08 修正 systemd 问题归属：`0001/0002` 只检查执行路径与权限，`shell_interpolation`/`dynamic_script`/`dynamic_interpreter` 统一由 `0003` 判定；桌面复扫确认 `display-manager.service`、`lightdm.service` 的 `ExecStartPre` 仅出现在 `systemd-0003`。
- 入口与运行时：根目录 `main.py` 同时服务源码 clone 和 bundle；无参数即扫描，有参数透传给原 CLI；`vendor/runtime-deps.zip` 固定 click 8.1.7、Jinja2 3.1.4、MarkupSafe 2.1.5，均为纯 Python。`scripts/build_runtime_vendor.py` 重新生成该包，`scripts/build_bundle.py` 只复用同一入口和依赖。
- bundle：运行 `python scripts\build_bundle.py` 生成 `dist\kylin-audit.tar.gz`；体积和 SHA256 以实际构建产物为准，不在文档中固化。
- 上一轮四机回归（PASS/STRICTER/FAIL/N/A/NEED_REVIEW/COLLECT_ERROR）：Ubuntu `3652/8/5/11/27/0`；CentOS `2457/28/2/19/21/0`；Kylin V11 `5897/84/8/17/53/0`；Kylin 桌面 `7932/92/36/31/48/0`。
- 本轮 Kylin 双机门禁（`direct-privilege-v6`）：Kylin 服务器 `FAIL`（`device_nodes-0018`，`/dev/vhost-net` 实际 `0666 root:kvm`，other 可写）；Kylin 桌面 `FAIL`（`polkit-0018` + `polkit-0045`；`/dev/vhost-net` 实际 `0600`，不触发设备门禁）。最终报告：`outputs/kylin-server-gate-r7/report.html`、`outputs/kylin-desktop-gate-r7/report.html`。
- 2026-12-08 降噪回归（r4）：Kylin 桌面 `PASS=6693/STRICTER=90/FAIL=2/N/A=31/NEED_REVIEW=24/COLLECT_ERROR=1`，FAIL `20 -> 2`，18 个共享库改列潜在风险；Kylin 服务器 `PASS=4713/STRICTER=36/FAIL=1/N/A=18/NEED_REVIEW=4/COLLECT_ERROR=0`。两台 `systemd-0007` 未审批聚合项清零；门禁结论未变（桌面 `polkit-0018`+`polkit-0045`，服务器 `device_nodes-0018`）。报告：`outputs/kylin-desktop-report-cleanup-r4/report.html`、`outputs/kylin-server-report-cleanup-r4/report.html`。
- 2026-12-08 polkit action 逐项展示（桌面）：`PASS=6693/STRICTER=90/FAIL=2/N/A=31/NEED_REVIEW=25/COLLECT_ERROR=1`；较 r4 仅因原聚合条目拆成两个 action 条目而增加 1 条，不新增扫描风险；门禁仍为 `polkit-0018`+`polkit-0045`。报告：`outputs/kylin-desktop-polkit-actions-r1/report.html`。
- 2026-12-04 复扫 `192.168.204.174`（`cl-pc`，Kylin V11，`cl` + sudo 全盘 root 扫描，`direct-privilege-v6`）：`PASS=8011/STRICTER=5/FAIL=97/N/A=32/NEED_REVIEW=85/COLLECT_ERROR=3`；门禁 `FAIL`，7 条原因（`dac` 3、`systemd_service` 2、`capabilities` 1、`polkit` 1）。其中 `/etc/udev/rules.d/99-mwv207.rules` 为 `cl:cl 0644`，已纳入门禁；`cl` 所有的 `*.so` 库按 v6 口径只作风险提示，不入门禁。报告：`outputs/scan-192.168.204.174-root-r2/report.html`。
- 2026-12-07 设备节点未纳管降噪：Kylin 桌面未匹配基线的 `/dev/cuse`、`/dev/ttyprintk`、`/dev/userio`（均 `root:root 0600`）不再报潜在风险，`NEED_REVIEW 32 -> 29`，门禁结论不变；报告：`outputs/kylin-desktop-uncovered-r2/report.html`。`pytest 421 passed`。
- 2026-12-07 白名单补齐后复扫：Kylin 桌面 `PASS=8133/STRICTER=92/FAIL=37/N/A=31/NEED_REVIEW=32/COLLECT_ERROR=1`，SUID/capability 异常由 20 条降到 4 条（`/usr/bin/at` 权限位不符、`qaxbrowser-sandbox`、`vmware-user-suid-wrapper`、`gst-ptp-helper` 更严格）；Kylin V11 `PASS=6069/STRICTER=86/FAIL=8/N/A=18/NEED_REVIEW=17/COLLECT_ERROR=0`，SUID/capability 异常由 36 条降到 0 条；门禁结论不变（桌面 `polkit-0018`+`polkit-0045`，服务器 `device_nodes-0018`）。报告：`outputs/kylin-desktop-whitelist-r1/report.html`、`outputs/kylin-server-whitelist-r1/report.html`。
- 降噪前历史回归：Ubuntu `3649/8/8/562/86/0`；CentOS `2456/28/4/380/65/0`；Kylin V11 `5895/84/11/684/132/0`；Kylin 桌面 `7928/92/39/629/148/0`；四台 systemd NEED_REVIEW 合计 `344 -> 60`、N/A `2177 -> 0`。历史报告目录：`outputs/upstream-ubuntu-noise-r1`、`outputs/upstream-centos-noise-r1`、`outputs/kylin-server-noise-r1`、`outputs/kylin-desktop-noise-r1`。
- 口径调整后报告目录：`outputs/upstream-ubuntu-wording-r1`、`outputs/upstream-centos-wording-r1`、`outputs/kylin-server-wording-r1`、`outputs/kylin-desktop-wording-r1`。

## 已知真实问题

- 组可写（`0664` 等）项仍判 `FAIL`：权限位确实比基线宽松，属事实成立；是否可被非特权用户利用取决于属组成员，报告按“潜在风险”交人工复核，不按组成员自动降级（2026-11-30 用户决定不改代码）。V11 `nftables.service`、CentOS `cloud-config.target`/`cloud-init.target` 属此类；`/dev/vfio/vfio 0666` 是 VFIO 容器控制节点，按 v4 口径不纳入硬门禁；桌面 `/ 0775` 仍按事实 FAIL 交复核。

- `cl-pc`（192.168.204.174）`/usr/bin/find`：`0755 root:root`，带 `cap_dac_override+ep, cap_sys_rawio+ep`；通用命令带文件权能，普通用户执行即可绕过 DAC，已纳入 `direct-privilege-v6` 门禁。
- Kylin 桌面 `polkit-0018`：`udisks2.encrypted-unlock-system/active` 实际 `yes`，基线要求 `auth_admin_keep`；已纳入 `direct-privilege-v6` 门禁，桌面报告因此判 `FAIL`，不应放行出厂。
- Kylin 桌面 `polkit-0043`：4 个规则文件未入基线，待确认来源和内容。
- Kylin 桌面 `polkit-0045`：`org.kylin.uninstaller.action` 默认授权 `any=yes` 且 `exec.path=/usr/bin/rm`、无 argv 注解；普通用户可无认证删除 root 文件，已纳入门禁。
- Kylin 桌面 `com.boxmanager.qt.systemdbus.policy`：XML 结构损坏，policy 采集记 1 条 `COLLECT_ERROR`；不是门禁项。
- systemd 保留 FAIL：Ubuntu 0；CentOS 0；Kylin V11 `accounts-daemon.service`（`systemd-0005`）、`qemu-pr-helper.service`（`systemd-0004`）；Kylin 桌面 `e2scrub@.service`、`e2scrub_reap.service`（均 `systemd-0004`）。
- Ubuntu 保留 FAIL：`/dev/btrfs-control`、`/dev/console`、`/dev/vfio/vfio`、PackageKit/fwupd polkit。
- CentOS 保留 FAIL：`cloud-config.target`/`cloud-init.target` 均为 `0664`。

## 后续计划

1. **默认不开发**：当前版本可验收；无新指令不扫描、不改代码、不扩展范围。
2. **修复流程**：复现并加失败测试 → 修改 collector/checker → `pytest` → `validate-baseline` → 受影响主机回归并比较 FAIL 集合 → 重建 bundle → 显式提交 → 更新本文件。
3. **P1 可选**：polkit `.rules`/`.pkla` 内容哈希或高风险模式扫描；先确定误报接受度和每机首次审批方案。
4. **P2 可选**：CentOS 8 本机 bundle 支持（Python≥3.8）或新增参考主机；需用户授权。
5. **暂不做**：服务器整改、与当前基线无关的加固建议。
