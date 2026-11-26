# kylin-permission-audit

Kylin Linux 权限基线工程化排查工具。

- 运行期只读取 JSON 基线，不依赖 Excel 解析库
- 支持 DAC、SUID/SGID、文件 capability、设备节点、udev 规则、systemd 服务配置六类检查
- 根据系统标识自动选择桌面版或服务器版参考基线
- 在目标系统内只读采集并输出 JSON / HTML 报告

## 基线文件

项目同时保留两份基线文件，用途不同：

- `baselines/kylin-permission-baseline.xlsx`：人工查看、评审和维护的完整基线，同时包含 cron、polkit 等尚未工程化的内容。
- `baselines/kylin-permission-baseline.json`：运行时唯一判定标准，包含已实现的 DAC、SUID/SGID、capability、设备节点、udev 和 systemd 服务配置规则。

JSON 基线只保存“应该是什么”，运行结果中的实际值来自目标机现场采集：DAC/SUID/SGID/capability 通过全盘扫描，设备节点、udev 和 systemd 通过只读 inventory 脚本采集。采集器输出事实数据，由 checker 对照 JSON 基线完成判定。

Excel 修改后不会在运行时自动转换。需要人工对照修改 JSON，再执行校验和回归测试。当前尚未工程化的是 cron 定时任务和 polkit 策略；待基线结构稳定后，再考虑统一事实源或增加转换工具。

默认参考口径：

- 桌面版：Ubuntu 26.04
- 服务器版：CentOS 8.2
- `common` 规则在两种系统上都会执行

扫描时默认从 `os-release` 的 `NAME`、`VERSION`、`VERSION_US`、`PRETTY_NAME` 等字段自动识别桌面/服务器。无法识别或标识冲突时会终止，并要求显式指定 `--profile desktop` 或 `--profile server`。

## 结果状态

- `PASS`：实测与基线一致
- `STRICTER`：实测比基线更严格，可接受
- `FAIL`：实测比基线更宽松，或属主、属组、能力超出允许范围
- `NOT_APPLICABLE`：基线资源在目标机上不存在
- `NEED_REVIEW`：基线规则无法自动判定，需要人工确认
- `COLLECT_ERROR`：采集命令失败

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

- `result.json`：完整证据，包含全部 PASS/NOT_APPLICABLE 明细和原始采集输出
- `summary.json`：轻量分析视图，只展开 FAIL/STRICTER/NEED_REVIEW/COLLECT_ERROR；PASS/NOT_APPLICABLE 仅保留计数，基线规则按 ID 去重
- `report.html`：供人工查看的分状态报告

日常复核优先读取 `summary.json`。需要追溯某条结论或原始命令输出时，再按 finding 的 `baseline_id`、`resource` 到 `result.json` 定向查询，避免直接加载完整结果。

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

HTML 明细只列出非 `PASS` 结果，`PASS` 只计入顶部汇总；命令原始输出和退出码保留在 `result.json` 中。
