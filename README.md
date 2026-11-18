# kylin-permission-audit

Kylin Linux 权限基线工程化排查工具。

当前第一轮实现：

- 导入并校验 `baselines/kylin-permission-baseline.xlsx`
- 支持 DAC、SUID/SGID、capabilities 三类基线
- 支持本地与 SSH 只读采集，SSH 密码只从环境变量读取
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

## 快速开始

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
kylin-audit validate-baseline --baseline baselines/kylin-permission-baseline.xlsx
```

## 扫描

```bash
kylin-audit scan \
  --baseline baselines/kylin-permission-baseline.xlsx \
  --host 10.60.112.63 \
  --user root \
  --password-env KYLIN_AUDIT_PASSWORD \
  --output-dir outputs/kylin
```

本地扫描：

```bash
kylin-audit scan \
  --baseline baselines/kylin-permission-baseline.xlsx \
  --local \
  --output-dir outputs/local
```

扫描结束后，`result.json` 保存结构化结果和采集证据，`report.html` 供人工查看；后续可用 `report` 命令从 JSON 重新生成 HTML。
HTML 明细只列出非 `PASS` 的结果，`PASS` 仅计入顶部汇总；采集证据每段输出只保留前 2000 个字符，完整内容始终在 `result.json` 中。
