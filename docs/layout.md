# 布局与清单

X-Core 按**生命周期**分根，而不是按层：

| 根 | 升级时 | 备份 | 能否删除 |
|---|---|---|---|
| `core/` | 整体替换 | 要（源码） | 不能 |
| `studio/` | 整体替换 | 不要 | 不能（本公开快照不含） |
| `memory/` | **永不替换** | **唯一备份单元** | 绝不 |
| `sandbox/` | 不动 | 不要 | 可以整个删 |

公开快照只带 `core/`；`memory/`、`sandbox/` 是运行时目录，首次运行由代码创建。
`studio/` 是桌面客户端，属于私有部分，不在本仓库。

## 唯一清单：xcore.json

所有路径写在仓库根的 `xcore.json`，三端各自读取：

- Python：`core/agent/xchat/paths.py`
- Node：`core/modules/paths.js`
- C++ 引擎：`core/engine/src/main.cpp`（从 exe 向上找清单）

改目录只改清单一处。引擎 `--manifest` 输出机器契约到
`contracts/engine-cli.json`，`build.bat` 会生成并校验。

## 目录

```
core/
  engine/src/      C++ 引擎（scan / pipe / db / deobfuscate / verify / native）
  agent/xchat/     Python agent（kernel / providers / memory / server / tools）
  modules/         Node 模块（native / web / deobfuscator）
  rules/           通用规则 + 算法/商业壳指纹
  scripts/         契约生成、路径解析、校验
  tests/
  tools/
contracts/         engine-cli.json
docs/              本文档
xcore.json         布局清单
build.bat          MSVC 构建
xchat.bat          CLI 入口
```

## 运行时目录

- `memory/`：判例库、知识库、会话、账本；永不入库。
- `sandbox/`：样本、临时输出、缓存、模型/运行时；可删可重建。

两者都在 `.gitignore` 中。
