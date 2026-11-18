# kylin-permission-audit

Kylin Linux 权限基线工程化排查工具。

- 导入并校验 `baselines/kylin-permission-baseline.xlsx`
- 支持 DAC、SUID/SGID、capabilities 三类基线
- 在目标系统内本地执行，只读采集，不修改系统
- 输出 JSON / HTML 报告
- 基线内容全部来自 Excel，代码不内置检查项，便于基线表独立迭代

暂不覆盖设备节点、systemd、cron、polkit 四类 sheet；这些会作为后续检查器逐步接入。

## 结果状态

- `PASS`：实测与基线一致
- `STRICTER`：实测比基线更严格，可接受
- `FAIL`：实测比基线更宽松、属主或能力超出允许范围
- `NOT_APPLICABLE`：基线资源在目标机上不存在
- `NEED_REVIEW`：基线规则无法自动判定，需要人工确认
- `COLLECT_ERROR`：采集命令失败

## 在目标系统内执行（推荐）

工具以普通 Python 项目目录交付，目标系统只需要 `python3`（3.9 及以上），不需要 pip，也不需要联网。

在开发机打包：

```bash
python scripts/build_bundle.py
```

产物是 `dist/kylin-audit/` 目录和对应的 `dist/kylin-audit.tar.gz`，依赖和内置基线都已随包携带。拷进目标系统后解压，用 root 进入目录执行：

```bash
tar xzf kylin-audit.tar.gz
cd kylin-audit
python3 main.py scan --local --output-dir /root/kylin-audit-run
```

`--local` 表示直接在本机采集，不经过 SSH。报告写在 `/root/kylin-audit-run/` 下：`result.json` 保存结构化结果和完整采集证据，`report.html` 供人工查看。

换成新版基线表时，把 Excel 一并拷进去，用 `--baseline` 指定：

```bash
python3 main.py scan --local \
  --baseline /root/kylin-permission-baseline.xlsx \
  --output-dir /root/kylin-audit-run
```

单独校验基线能否解析：

```bash
python3 main.py validate-baseline
```

## 从运维机远程扫描（可选）

只在开发调试时使用，需要安装 `ssh` 额外依赖（paramiko）。工具本身的日常使用都在系统内执行。

```bash
pip install -e ".[ssh]"
kylin-audit scan \
  --baseline baselines/kylin-permission-baseline.xlsx \
  --host 10.60.112.53 \
  --ssh-key ~/.ssh/id_ed25519 \
  --output-dir outputs/kylin
```

## 开发

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

扫描结束后可以用 `report` 命令从 JSON 重新生成 HTML：

```bash
python3 main.py report --result /root/kylin-audit-run/result.json --format html
```

HTML 明细只列出非 `PASS` 的结果，`PASS` 仅计入顶部汇总；采集证据每段输出只保留前 2000 个字符，完整内容始终在 `result.json` 中。
