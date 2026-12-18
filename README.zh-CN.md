# Gemini Desktop Bridge (`gemini-desktop-bridge`)

[English](README.md) | **简体中文**

> **免责声明**：本项目为**非官方、独立的第三方开源项目**，与 Google LLC 无任何关联，亦未获得其认可或赞助。“Gemini” 为 Google LLC 的商标。请用户自行评估并在遵守相关服务条款的前提下于本机使用。

专为 Windows 端 **Gemini Desktop** 打造的统一本地伴生守护服务（**双协议 MCP 桥接 + 持久化 ConPTY 交互终端 + 四层安全审批控制台**）。

由于 Gemini 桌面端会话未直接暴露无沙箱的本地终端与自定义 `stdio` / `Streamable HTTP` MCP 连接，**Gemini Desktop Bridge** 通过单进程守护架构（`daemon.py` / 独立无依赖单文件 `GeminiDesktopBridge.exe`）将会话侧信道目录（`%USERPROFILE%\.gemini\tasks\<account>\c_<chatId>\workspace`）转化为高速本地双通道总线（`.mcp` + `.shell`），并自动关联你在 Gemini 桌面端为各会话选定的真实项目工作区。

## 使用方法（快速上手）

1. **添加 Skill 技能**：点击下方分享链接，在打开的页面中点击添加即可将技能导入你的 Gemini 账号：
   [点击添加 Gemini Desktop Bridge 技能](https://gemini.google.com/customize/skills/d/19CmJd470f1Ai2D3bAUUCBmeRXvaPj8wU?usp=sharing)
2. **启动客户端程序**：双击运行独立单文件 `GeminiDesktopBridge.exe`（无需安装 Python），或运行 `start_daemon.bat` / `python daemon.py --replace`。
3. **切换任务模式并 `@` 技能**：在 Gemini 桌面端使用时，将对话切换到**任务模式（Task Mode）**，并在输入消息时 `@` 刚刚添加的技能。
4. **开始正常使用**：之后即可直接在对话中执行持久化本地终端命令与已配置的 MCP 工具，所有操作均受本地四层安全审批保护。

## 核心特性

### 1. 单进程双通道守护 (`daemon.py`)

- **`.mcp` 结构化工具与双协议外部 MCP 总线**
  - **内置工具**：`run_command`（单次命令）、`list_dir`、`read_file`、`echo`。
  - **双协议 MCP 管理 (`mcp_manager.py`)**：同时支持本地 **`stdio`**（自动解析 Windows `.cmd`/`.exe` 可执行路径，支持 Keep-Alive 常驻连接池复用）与远端 **`Streamable HTTP`**（支持 `application/json`、`text/event-stream` SSE、`Mcp-Session-Id` 会话保持与 Bearer Token 鉴权）。
  - **零往返工具投影**：已启用并探活的 MCP 工具列表自动写入 `.mcp/manifest.json` 的 `mcp_catalog` 字段，并支持 `mcp_list` / `mcp_call` 调用。
- **`.shell` 持久化 ConPTY 伪交互终端 (`interactive_shell.py`)**
  - 按需唤醒长生命周期 `cmd.exe`（内置 `pywinpty` 原生 Windows ConPTY 支持，无依赖环境自动回退标准管道），`cd` 与环境变量跨命令持久保持。
  - 通信协议：`.shell/console.txt`（`[READY]` → `[RUNNING]` → `[END]` → `[READY]`）、`.shell/stdin`（交互输入）、`.shell/interrupt`（Ctrl-C 中断进程树）。
- **真实 Gemini 选定工作区自动映射 (`workspace_resolver.py`)**
  - 自动读取 `%LOCALAPPDATA%\Gemini\connected_folders.json` 中的 `byChat` 绑定关系：UI 界面清晰区分 **`c_*` 会话 ID** 与**真实选定工作区路径**（未选定工作区的会话显示为空，不再将内部临时目录当作项目工作区），且终端默认 `cwd`、文件读写边界及 AI 代审上下文自动对齐用户选定的工作区。

### 2. 四层命令安全治理 (`policy_engine.py` + `auto_reviewer.py` + `gui_console.py`)

所有来自 `.shell`、`run_command` 以及设为 `ask` 级别的外部 `mcp_call` 统一经过四层防护：

1. **命令红线（最高优先级硬拦截）**
   - 自动递归剥离包装器（`cmd /c`、`powershell -c / -EncodedCommand` Base64 解码、`bash -c`、`python -c`、`node -e`），还原 `cmd.exe` 的 `^` 混淆转义（如 `f^o^r^m^a^t`），并按引号感知切分 `& / && / || / ; / |` 复合命令。
   - 内置 13 类高危破坏红线（`format`、`diskpart`、`bcdedit`、`mkfs`、`cipher /w`、`vssadmin/wbadmin delete`、`shutdown/reboot`、`reg delete/import/save`、盘符根或系统目录递归删除等），在任何策略（含 `allow_all` 与 AI 代审）下均不可绕过。
2. **分段级命令白名单与本会话授权**
   - 支持 `prefix`（令牌边界前缀）、`exact`（精确全文）、`regex`（正则）永久白名单及 `session`（本会话临时免审）。
   - 复合命令 `A & B` 必须**每一段**均命中白名单且不含重定向（`>` / `<`）或命令替换才自动放行；内置宽泛解释器保护，禁止误将裸 `cmd`、`powershell`、`python`、`node` 存为通配前缀。
3. **代我审核（AI Guardian Auto-Review）**
   - 支持 `off`、`strict`（保守模式：仅 `low` 只读操作放行）、`balanced`（平衡模式：常规开发测试放行，高危或存疑转人工）与自定义偏好。
   - 原生支持 **OpenAI 兼容接口**、**Anthropic Messages**、**Google Gemini** 三种协议，API Key 独立隔离于 `.auto_review_secret.json`。
   - **代码级安全护栏**：凡命中静态高危特征或模型评定 `high` 风险，代码层强制降级转交人工图形弹窗；超时或异常一律安全回退人工弹窗。
4. **命令与 MCP 按天审计日志 + 用户目录统一存储 (`audit_logger.py`)**
   - **统一存储于用户主目录**：配置文件（`config.json`）、敏感密钥（`.auto_review_secret.json`、`.mcp_secrets.json`）与审计日志全部存放在 `%USERPROFILE%\.gemini-desktop-bridge` 下，与 `.gemini` 同级存放；首次启动时自动从旧程序目录无损迁移已有配置。
   - **按天落盘与半年自动轮转**：分别将每条命令裁决/执行（`logs/commands/YYYY-MM-DD.jsonl`）与每次 MCP 请求/工具调用（`logs/mcp/YYYY-MM-DD.jsonl`）以结构化 JSONL 按天持久化，自动脱敏凭据与 Token，并自动清理超过 **180 天（半年）** 的过期日志文件。
5. **多语言（中/英跟随系统）高 DPI 七页签控制台、状态栏托盘与置顶审批弹窗**
   - **系统显示语言自动跟随 (`i18n.py`)**：自动读取操作系统界面语言并在**简体中文**与**英语 (English)** 之间自适应切换（亦可通过环境变量 `GDB_LANG=en|zh` 手动指定）。
   - **最小化缩回状态栏托盘与关闭记忆 (`tray_icon.py`)**：最小化时自动缩回到系统状态栏（托盘通知区）而不再占用普通任务栏窗口；点击关闭 (`X`) 按钮时询问**最小化到状态栏**还是**退出程序**，并支持勾选「**记住我的选择**」（后续可随时在窗口底部状态栏或托盘右键菜单一键重置）。
   - 置顶审批卡片弹窗：底部操作按钮栏优先锚定并动态锁定弹窗最低尺寸，在后台缩回托盘期间遇到需确认命令仍会自动置顶弹出（提供 **允许一次 / 本会话允许 / 加入白名单 / 拒绝执行**）。
   - 七页签守护控制台（内置高 DPI 缩放感知与最低窗口宽度保护）：**监控与会话**、**待审命令**、**命令红线**（含规则沙盘测试器）、**命令白名单**、**代我审核 (AI)**、**MCP 服务**（支持 Claude Desktop / Cursor `mcpServers` JSON 一键粘贴导入、密钥隔离存储 `.mcp_secrets.json` 及在线 Tool Inspector 试运行沙盘）、**审计日志**（按日期与关键词检索每日命令与 MCP 审计记录，支持查看完整 JSON 详情与一键打开 `%USERPROFILE%\.gemini-desktop-bridge`）。

## 安装与单文件 EXE 打包

### 方式一：运行或编译无依赖单文件 `GeminiDesktopBridge.exe`

打包后的 `GeminiDesktopBridge.exe` 已内嵌 Python 运行时、Tkinter 图形界面与 Windows ConPTY 原生组件，目标机器无需安装 Python 或任何第三方库：

```cmd
:: 一键编译生成独立单文件 EXE（输出至 dist\GeminiDesktopBridge.exe 并同步复制到根目录）
build_exe.bat
```

### 方式二：从 Python 源码启动（Python 3.10+）

核心功能与 GUI 仅依赖 Python 标准库；在 Windows 上推荐安装可选的 `pywinpty` 以启用原生 ConPTY：

```cmd
pip install -r requirements.txt
if not exist config.json copy config.example.json config.json

:: 启动守护服务（若同目录已存在 GeminiDesktopBridge.exe 则优先启动 EXE，否则使用 pythonw 启动）
start_daemon.bat

:: 或使用命令行直接运行源码
python daemon.py --replace

:: 无界面后台模式 / 仅初始化协议文件
python daemon.py --no-gui --replace
python daemon.py --seed --once
```

## 自动化测试

四套自包含测试均在独立临时目录中运行，不会影响真实的 `%USERPROFILE%\.gemini` 会话：

```cmd
python -m py_compile audit_logger.py tray_icon.py i18n.py workspace_resolver.py mcp_manager.py policy_engine.py auto_reviewer.py gui_console.py daemon.py bridge.py interactive_shell.py build_exe.py
python test_roundtrip.py
python test_interactive.py
python test_daemon_policy.py
python test_mcp_gui.py
```

## 目录结构

```text
gemini-desktop-bridge/
  daemon.py               # 单进程统一守护服务入口（MCP + ConPTY + GUI）
  gui_console.py          # 中英双语高 DPI Tkinter 七页签控制台、关闭询问框与置顶安全审批弹窗
  audit_logger.py         # 按天保存的命令与 MCP JSONL 审计日志器（最长 180 天自动清理、凭据脱敏）
  tray_icon.py            # 纯标准库 Win32 系统状态栏托盘图标与右键菜单控制器
  i18n.py                 # 操作系统显示语言自动检测与中英双语词典
  workspace_resolver.py   # 读取 Gemini connected_folders.json 映射 c_* 会话与真实选定工作区
  mcp_manager.py          # 双协议 MCP 管理器（stdio 常驻连接池 + Streamable HTTP + 密钥隔离 + JSON 导入）
  policy_engine.py        # 命令拆壳解析、命令红线、分段白名单与审批工单队列
  auto_reviewer.py        # 多协议 AI「代我审核」引擎与安全护栏
  bridge.py               # .mcp 文件总线执行器与动态 mcp_catalog 投影
  interactive_shell.py    # .shell 持久化 ConPTY 终端引擎
  mcp_stdio_client.py     # 纯标准库单次 stdio MCP 客户端
  build_exe.py            # 纯标准库多尺寸图标生成与 PyInstaller 单文件 EXE 打包器
  build_exe.bat           # Windows 一键生成无依赖单文件 GeminiDesktopBridge.exe
  start_daemon.bat        # Windows 一键启动脚本（自动接管替换旧进程）
  config.example.json     # 配置模板（不含个人路径与敏感凭据）
  requirements.txt        # 可选运行时依赖清单（pywinpty）
  README.md               # 英文说明文档（默认）
  README.zh-CN.md         # 简体中文说明文档
  LICENSE                 # MIT 开源许可证
```

## 友情链接

- [LINUX DO](https://linux.do/) — Where possible begins. 真诚、友善、团结、专业，共建你我引以为荣之社区。
