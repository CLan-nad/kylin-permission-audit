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

## 最简使用（推荐）

目标系统只需要 Python 3.8 及以上，不需要 pip，也不需要联网安装依赖。运行时依赖已经包含在仓库的 `vendor/runtime-deps.zip` 中：

```bash
git clone https://github.com/CLan-nad/kylin-permission-audit.git
cd kylin-permission-audit
sudo python3 main.py
```

执行期间会显示当前阶段、采集子步骤和耗时；长时间步骤在终端同一行刷新处理时间和状态，不会重复刷屏。
不带参数时会自动执行本地扫描、自动识别桌面版/服务器版，并输出到项目根目录下的：

```text
output/
```

报告文件：

- `report.html`：供人工查看的报告
- `result.json`：主结果，默认只保留非 PASS 明细
- `result.full.json.gz`：含完整 PASS 明细的压缩结果
- `evidence.json.gz`：原始采集输出

后续需要查询结果时，继续使用同一个入口，不需要安装包：

```bash
python3 main.py query --result output/result.json --stats
python3 main.py query --result output/result.json \
  --status FAIL --checker dac --limit 20
python3 main.py validate-baseline
```

也可以指定输出目录或显式系统类型：

```bash
sudo python3 main.py scan --local --output-dir output
sudo python3 main.py scan --local --profile server --output-dir output
```

如果目标机不能直接访问 GitHub，可以在开发机生成离线包：

```bash
python scripts/build_bundle.py
```

将 `dist/kylin-audit.tar.gz` 拷入目标机后执行：

```bash
tar xzf kylin-audit.tar.gz
cd kylin-audit
sudo python3 main.py
```

## 从运维机远程扫描（可选）

远程扫描仅用于开发和调试，需要安装 `ssh` 额外依赖（paramiko）。日常使用仍建议在目标系统内通过 `--local` 执行。

```bash
pip install -e ".[ssh]"
kylin-audit scan \
  --baseline baselines/kylin-permission-baseline.json \
  --host 10.60.112.53 \
  --ssh-key ~/.ssh/id_ed25519 \
  --output-dir output/kylin-desktop
```

## 开发

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

### 维护 YAML 规则

规则编辑源位于 `rules/`，一条规则一个 YAML 文件，按 `checker/reference/id` 分目录；`rules/manifest.yaml` 固定规则顺序。修改 YAML 后生成运行时 JSON：

```bash
python scripts/build_baseline.py --write
python scripts/build_baseline.py --check
```

`--check` 会校验 YAML 并与 `baselines/kylin-permission-baseline.json` 做字节比较；目标机运行时仍然只读取 JSON，不需要安装 PyYAML。Excel 同步脚本继续读取生成的 JSON。

扫描结束后可以从 JSON 重新生成 HTML：

```bash
python3 main.py report --result output/result.json --format html
```

如果同目录存在 `result.full.json.gz`，`report` 会自动改用它，因此重建的 HTML 与扫描时生成的版本一致；只有完整结果丢失时才会退化为缺少 PASS 行的版本。

HTML 明细只列出非 `PASS` 结果，`PASS` 只计入顶部汇总。默认不保存逐条 `PASS` 记录（实测占 `result.json` 体积的 75% 以上），仅保留计数与分布；需要逐条回溯时加 `--keep-pass`。原始采集输出默认写入 `evidence.json.gz`，`result.json` 只保留命令、退出码、输出大小和 sha256 索引。
