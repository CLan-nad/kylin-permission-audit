# 运行时依赖

`runtime-deps.zip` 是仓库内置的纯 Python 运行时依赖包，供根目录 `main.py`
在没有 pip、没有网络的目标机上直接使用：

- click 8.1.7
- Jinja2 3.1.4
- MarkupSafe 2.1.5

`main.py` 会将该文件加入 `sys.path`，因此目标机只需具备 Python 3 即可运行。
如需重新生成，请使用项目开发环境执行：

```bash
python scripts/build_runtime_vendor.py
```

第三方许可证见 `THIRD_PARTY_LICENSES.txt`。
