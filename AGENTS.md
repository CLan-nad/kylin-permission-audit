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

## 当前状态（2026-11-27）

- 最近功能提交：`4c92af8 fix: validate inventoried polkit rule file permissions`。
- 八类基线已全部纳入，`deferred_sheets: []`；基线版本 `2026.11.27`，规则 148 条（其中 content rules 54 条）。
- 判定语义：已审批对象发生权限、能力、内容或执行链变化判 `FAIL`；未审批的 SUID/capability/systemd/cron 对象判 `NEED_REVIEW`；明确危险配置仍判 `FAIL`。高风险未审批 capability 在 `actual.review_priority` 标记为 `high`。
- systemd `root_service_whitelist` 只审批 `active`、`enabled_not_running`、`generated`；`installed_not_running` 不逐项产生 finding。cron 未列出的 root 入口改为 `NEED_REVIEW`；cron 文件权限、属主、执行链和环境变量问题仍按原逻辑处理。
- 验证：`pytest` 313 passed；`validate-baseline` 通过（SHA256 `af013943965810e8caa21e6a9a31dec3c5cf8e082168657b6148b84484fb08e4`）。服务端 e2e 证据按新逻辑离线重算：PASS 5894 / STRICTER 84 / FAIL 12 / N/A 684 / NEED_REVIEW 132；FAIL 由 332 降至 12，`systemd-0007` 由 309 FAIL 变为 69 NEED_REVIEW + 27 PASS，11 项白名单外高风险 capability 转为 NEED_REVIEW。
- 桌面历史证据重算：总 FAIL 272→45，`systemd-0007` 227 FAIL→92 NEED_REVIEW + 33 PASS。剩余 systemd FAIL 均为明确危险配置。
- polkit 补充：`polkit-0043` 现在对“已在基线、但 0033-0042 未做权限校验”的规则文件执行属主、权限和符号链接链检查；服务端 e2e 的 12 个规则文件中 11 个仅盘点路径已补检，0 问题。
- 产物：`dist\kylin-audit.tar.gz` 已重建并通过 bundle 内基线校验（293033 bytes，SHA256 `47E3ECE62547CFC3565DB0D7F081CD79B39763516A4FDAF4FBDCC64BC635EB44`）。
- 待办：仅剩桌面目标 `10.60.112.65` 的只读现场 e2e，需可用 SSH 凭据，不阻塞交付。
- 文档：`docs/HANDOFF.md` 已移除；不再新增 `TASK.md`，后续状态在本节原地更新。
