# kylin-permission-audit

Kylin Linux 权限基线工程化排查工具。

- 运行期只读取 JSON 基线，不依赖 Excel 解析库
- 支持 DAC、SUID/SGID、文件 capability、设备节点、udev 规则、systemd 服务配置、cron 定时任务、polkit 策略八类检查
- 根据系统标识自动选择桌面版或服务器版参考基线
- 在目标系统内只读采集并输出 JSON / HTML 报告

## 基线文件

项目同时保留两份基线文件，用途不同：

- `baselines/kylin-permission-baseline.xlsx`：人工查看、评审和维护的完整基线。
- `baselines/kylin-permission-baseline.json`：运行时唯一判定标准，包含 DAC、SUID/SGID、capability、设备节点、udev、systemd 服务配置、cron 定时任务和 polkit 策略规则。

JSON 基线只保存“应该是什么”，运行结果中的实际值来自目标机现场采集：DAC/SUID/SGID/capability 通过全盘扫描，设备节点、udev、systemd、cron 和 polkit 通过只读 inventory 脚本采集。采集器输出事实数据，由 checker 对照 JSON 基线完成判定。

Excel 修改后不会在运行时自动转换。需要人工对照修改 JSON，再执行校验和回归测试。待基线结构稳定后，再考虑统一事实源或增加转换工具。

默认参考口径：

- 桌面版：Ubuntu 26.04
- 服务器版：CentOS 8.2
- `common` 规则在两种系统上都会执行

扫描时默认从 `os-release` 的 `NAME`、`VERSION`、`VERSION_US`、`PRETTY_NAME` 等字段自动识别桌面/服务器。无法识别或标识冲突时会终止，并要求显式指定 `--profile desktop` 或 `--profile server`。

## 结果状态

- `PASS`：实测与已审批基线一致
- `STRICTER`：实测比基线更严格，可接受
- `FAIL`：已审批对象的权限、能力、内容或执行链发生变化，或存在明确危险配置
- `NOT_APPLICABLE`：基线资源在目标机上不存在，或属于未实际暴露的对象
- `NEED_REVIEW`：未纳入审批白名单的新增对象，或基线规则无法自动判定
- `COLLECT_ERROR`：采集命令失败

SUID/SGID、capability、systemd 和 cron 的白名单表示“已审批清单”，不是安全结论：未收录的自研组件、新增服务和新增 root 任务进入 `NEED_REVIEW`；明确危险配置仍判 `FAIL`。

## 在目标系统内执行（推荐）

目标系统只需要 Python 3.8 及以上，不需要 pip，也不会联网安装依赖。Kylin V10 SP1 自带的 Python 3.8 可以直接运行 bundle。

在开发机打包：

```bash
python scripts/build_bundle.py
```

产物为 `dist/kylin-audit/` 和 `dist/kylin-audit.tar.gz`。将压缩包拷入目标系统后，以 root 执行：

```bash
tar xzf kylin-audit.tar.gz
cd kylin-audit
python3 main.py scan --local --output-dir /root/kylin-audit-run
```

报告位于 `/root/kylin-audit-run/`：

- `result.json`：主结果，包含非 PASS 明细（FAIL/STRICTER/NEED_REVIEW/COLLECT_ERROR/NOT_APPLICABLE）、采集证据索引（命令、退出码、耗时、输出字符数与 sha256），以及 PASS 的计数和按 checker/基线规则的分布（`aggregates`）；默认不落盘逐条 PASS 明细，需要完整留痕时加 `--keep-pass`
- `evidence.json.gz`：原始采集输出（stdout/stderr）单独 gzip 存放，sha256 记录在 `result.json`；需要内联到 `result.json` 时加 `--inline-evidence`
- `result.full.json.gz`：含逐条 PASS 明细的完整结果（gzip），只作为 `report` 重建 HTML 的输入，不用于人工阅读
- `report.html`：供人工查看的分状态报告

不再单独生成 `summary.json`：计数与分布已在 `result.json` 的 `summary` / `aggregates` 中，概览用 `query --stats` 按需生成。

日常复核先用 `query` 取有界视图，不要整文件读取 `result.json`：

```bash
# 总量、按 checker 分布、高频非 PASS 消息
python3 main.py query --result /root/kylin-audit-run/result.json --stats

# 只列 FAIL，按 checker 过滤，最多 20 行
python3 main.py query --result /root/kylin-audit-run/result.json \
  --status FAIL --checker dac --limit 20

# 按路径/消息/基线 ID 模糊定位
python3 main.py query --result /root/kylin-audit-run/result.json \
  --match liblogviewlib

# 需要结构化字段时输出 JSON（仍受 --limit 约束）
python3 main.py query --result /root/kylin-audit-run/result.json \
  --status NEED_REVIEW --limit 5 --json
```

每行包含状态、checker、资源、实际值（mode/属主/能力/unit）和基线 ID。需要原始命令输出时用 `zcat evidence.json.gz | jq`，避免直接加载完整结果。

指定外部 JSON 基线：

```bash
python3 main.py scan --local \
  --baseline /root/kylin-permission-baseline.json \
  --output-dir /root/kylin-audit-run
```

手动覆盖系统类型：

```bash
python3 main.py scan --local \
  --profile server \
  --output-dir /root/kylin-audit-run
```

单独校验 JSON 基线：

```bash
python3 main.py validate-baseline
```

## 从运维机远程扫描（可选）

远程扫描仅用于开发和调试，需要安装 `ssh` 额外依赖（paramiko）。日常使用仍建议在目标系统内通过 `--local` 执行。

```bash
pip install -e ".[ssh]"
kylin-audit scan \
  --baseline baselines/kylin-permission-baseline.json \
  --host 10.60.112.53 \
  --ssh-key ~/.ssh/id_ed25519 \
  --output-dir outputs/kylin-desktop
```

## 开发

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

扫描结束后可以从 JSON 重新生成 HTML：

```bash
python3 main.py report --result /root/kylin-audit-run/result.json --format html
```

如果同目录存在 `result.full.json.gz`，`report` 会自动改用它，因此重建的 HTML 与扫描时生成的版本一致；只有完整结果丢失时才会退化为缺少 PASS 行的版本。

HTML 明细只列出非 `PASS` 结果，`PASS` 只计入顶部汇总。默认不保存逐条 `PASS` 记录（实测占 `result.json` 体积的 75% 以上），仅保留计数与分布；需要逐条回溯时加 `--keep-pass`。原始采集输出默认写入 `evidence.json.gz`，`result.json` 只保留命令、退出码、输出大小和 sha256 索引。
