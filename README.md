# X-Core v1.0.0

本地化逆向分析运行时

规则扫描 + 能力契约 + 判例知识库 + 控制流去混淆 + 壳分类/脱壳 + Native 靶心定位 + Frida 探针生成。

一条链：**二进制特征识别 → 算法归类 → 经验沉淀 → 反混淆对抗**。引擎与 Python agent 全本地运行；
本地 LLM 通过 llama.cpp 的 OpenAI 兼容接口接入，云端只作可选降级（**出境前强制脱敏**）。

---

## 设计定位

**这是给 agent 用的工位，不是给人点的 GUI。**

人只在两端出现——开头定方向、结尾确认产出；中间由 agent 闭环完成。
引擎的设计标准是「**能把多少东西提前筛掉**」，不是「引擎自己能做多少事」。

能力统一注册为 **capability 契约**（`core/agent/xchat/kernel/`），CLI / MCP / GUI 都是它的客户端，
共用同一套能力与同一份行为契约。

---

## 能力全景（42 个 capability）

| 命名空间 | 数量 | 能力 |
|---|---|---|
| `engine.*` | 5 | 规则扫描 / Native 扫描 / 去混淆 / 验证 / 判例库统计 |
| `native.*` | 4 | APK 管线 / 壳分类 / Native 靶心定位 / Frida 探针生成 |
| `web.*` | 3 | Web 管线 / WASM 分析 / JSVM 分析 |
| `llm.*` | 3 | 问答 / 并行分发 / 路由预演 |
| `memory.*` | 5 | L1 精确 / L2 模糊 / L3 语义 / L4 情节 四级记忆库 |
| `agent.*` | 3 | 对话 / 案例库 / 调查 |
| `job.*` | 4 | 异步作业：提交 / 列表 / 输出 / 终止 |
| `goal.*` | 3 | 目标：读 / 设 / 改 |
| `verify.*` | 2 | 验证闸门 / 变异测试 |
| `knowledge.*` | 3 | 样本入库 / 统计 / 判例写入 |
| `fs.*` | 2 | 打补丁 / 检索（只回计数与文件名） |
| `ledger.*` | 1 | 调用账本：成本 / 延迟 / token / 实际执行模型 |
| `chat.*` | 2 | 历史 / 会话 |
| `code.*` | 1 | 代码执行 |
| `sh.*` | 1 | 命令执行（输出保头保尾） |

---

## 工程约束（写在契约里，不是文档里）

- **事件契约**：`started` 至多一次且必在首位，`result` / `error` 恰好一次且必在末位
- **前置拒绝不发 `started`** —— 尚未开始执行就发 `started`，等于撒谎
- **`verify.gate`：必须先证明检查能失败** —— 负对照必须良性失败
- **`verify.mutate`：变异测试** —— 故意改坏，证明检测真的会响
- **不伪造数据**：查不到的字段如实显示「不支持」
- **`unknown` 与 `clean` 严格分开**
- **出境前脱敏在 `llm.py` 内强制**，不交给调用方

---

## 项目结构

```
xcore/
├── core/
│   ├── engine/src/        # C++ 引擎：scan / pipe / db / deobfuscate / verify / native
│   ├── agent/xchat/       # Python agent：kernel / providers / memory / server / tools
│   ├── modules/           # Node：native / web / deobfuscator
│   ├── rules/             # 通用规则与算法/商业壳指纹
│   ├── scripts/           # 契约生成、路径解析、校验
│   ├── tests/
│   └── tools/             # 判例库与聚合工具
├── contracts/             # engine-cli.json（`xcore --manifest` 生成）
├── docs/layout.md
├── xcore.json             # 唯一布局清单
├── build.bat
└── xchat.bat
```

---

## 环境依赖

| 组件 | 版本 | 用途 |
|---|---|---|
| Windows | 10/11 x64 | 运行平台 |
| Visual Studio 2022 | MSVC v143 | C++ 编译（`build.bat` 直接调 `cl`） |
| Python | 3.10+ | agent 与工具脚本 |
| Node.js | 18+ | `core/modules` 分析脚本 |
| llama.cpp（可选） | 任意近期版本 | 本地模型，OpenAI `/v1/chat/completions` |

```powershell
pip install -r core\agent\xchat\requirements.txt
cd core; npm install; cd ..
```

---

## 构建与使用

```powershell
build.bat
```

产物：`core/engine/xcore.exe`，并生成/校验 `contracts/engine-cli.json`。

```powershell
core\engine\xcore.exe scan     <file> [--json]
core\engine\xcore.exe pipe     <input.json> [--json]
core\engine\xcore.exe db       stats
core\engine\xcore.exe native   --so <path> [--json]
core\engine\xcore.exe deobfuscate <input.js> --output <dir>
core\engine\xcore.exe verify   <orig.js> <unflattened.js>
core\engine\xcore.exe --manifest
```

日常使用直接运行 `xchat.bat` 进入自然语言交互。

### 本地模型（可选）

默认读取 `xcore.json` 的 `llm` 段（`127.0.0.1:8080`，OpenAI 兼容）：

```powershell
python core\scripts\llm_server.py start   # 需要自备 llama-server 与 GGUF
python core\scripts\llm_server.py status
```

模型与运行时不在仓库内；没有本地模型时，agent 走云端或直接报「本机无模型」。

---

## 公开快照范围

本仓库为**展示快照**，与开发主线相比：

- 不含判例库数据、分析产出、会话记录、GUI 客户端、本地模型资产
- 指纹只保留**通用算法与商业壳**；目标/厂商专属指纹不在此列
- 部分内部脚本与文档未包含
- `memory/`、`sandbox/` 为运行时目录，不纳入版本库

---

## License

MIT
