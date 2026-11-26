# 项目约定：kylin-permission-audit

## 上下文预算（硬约束）

单次扫描产物的大小：`result.json` 1.5-2 MB、`summary.json` 0.35-0.4 MB、`report.html` 0.1-1 MB（历史产物最大 16 MB）；`baselines/kylin-permission-baseline.json` 约 100 KB。整文件读取这些文件会迅速耗尽上下文，是历史会话反复触发压缩的直接原因。

1. 禁止用 `Get-Content` / `cat` / `ReadAllText` 或 `json.load` 后整体打印来读取 `outputs/**`、`dist/**`、`*.json`、`*.html`、`report*.md`。
2. 查看扫描结果只用 `kylin-audit query`（源码运行时用 `python -m kylin_audit.cli query`）：
   - 概览：`--stats`
   - 明细：`--status` / `--checker` / `--match` 过滤，配 `--limit`（默认 50）
   - 单次输出控制在 200 行以内，需要更多用 `--offset` 分页
3. 查看源码：先用 `rg -n "<pattern>" <dir>` 定位，再按行号读 20-60 行；不要整文件读取。
4. 需要样本时先 `--limit 5`；需要结构时只打印顶层键或指定字段，不要 `print(整个对象)`。
5. 生成报告或摘要时在脚本内完成聚合，只把聚合结果（计数、TOP N、样例不超过 5 条）带回对话。
6. `result.full.json.gz`、`evidence.json.gz` 是 gzip 二进制，只供 `report` 或解压后定向查询使用，不要当作文本读取。
7. `docs/` 与本项目任务无关：不读取、不暂存、不提交。
8. `outputs/`、`dist/` 已被 gitignore；提交时显式列出文件，禁止 `git add -A`。
