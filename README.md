# Gemini Desktop Bridge (`gemini-desktop-bridge`)

**English** | [简体中文](README.zh-CN.md)

> **Disclaimer**: This is an **unofficial, independent third-party open-source project**. It is not affiliated with, endorsed by, or sponsored by Google LLC. "Gemini" is a trademark of Google LLC. Use at your own discretion in accordance with applicable terms of service.

A unified local companion daemon for **Gemini Desktop** on Windows — providing **Dual-Transport MCP Bridging (`stdio` + `Streamable HTTP`)**, **Persistent Windows ConPTY Interactive Shell Sessions**, and a **4-Layer Command Security Console**.

Because Gemini Desktop sessions do not natively expose unsandboxed local shell execution or custom `stdio` / `Streamable HTTP` MCP servers, **Gemini Desktop Bridge** turns Gemini's per-conversation workspace side-channel (`%USERPROFILE%\.gemini\tasks\<account>\c_<chatId>\workspace`) into a fast, single-process bidirectional bus (`.mcp` + `.shell`), while automatically binding each `c_*` conversation to the real project folders you connect in Gemini Desktop.

## Quick Start (How to Use)

1. **Add the Gemini Skill**: Open the shared skill link and click **Add** to install it into your Gemini account:
   [Add Gemini Desktop Bridge Skill](https://gemini.google.com/customize/skills/d/19CmJd470f1Ai2D3bAUUCBmeRXvaPj8wU?usp=sharing)
2. **Launch the App**: Start `GeminiDesktopBridge.exe` (dependency-free standalone single-file executable) or run `start_daemon.bat` / `python daemon.py --replace`.
3. **Switch to Task Mode & `@` the Skill**: In Gemini Desktop, switch your conversation to **Task Mode** and `@` mention the added skill in your message.
4. **Ready to Use**: Gemini can now execute persistent local shell commands and call your configured MCP tools seamlessly under local security approval.

## Core Features

### 1. Single-Process Dual-Channel Daemon (`daemon.py`)

- **`.mcp` Structured Tool & Dual-Protocol MCP Bus**
  - **Built-in Tools**: `run_command` (one-shot execution), `list_dir`, `read_file`, `echo`.
  - **Dual-Transport MCP Manager (`mcp_manager.py`)**: Supports both local **`stdio`** servers (automatic Windows `.cmd`/`.exe` resolution + Keep-Alive persistent process pooling) and remote **`Streamable HTTP`** endpoints (`application/json` + `text/event-stream` SSE + `Mcp-Session-Id` tracking + Bearer Token auth).
  - **Zero-Roundtrip Tool Projection**: Enabled and probed MCP tools are automatically projected into `.mcp/manifest.json` (`mcp_catalog`) and callable via `mcp_list` / `mcp_call`.
- **`.shell` Persistent Windows ConPTY Interactive Terminal (`interactive_shell.py`)**
  - On-demand persistent `cmd.exe` sessions backed by native Windows ConPTY (`pywinpty`, with automatic stdlib pipe fallback), preserving `cd` working directories and environment variables across commands.
  - Side-channel files: `.shell/console.txt` (`[READY]` → `[RUNNING]` → `[END]` → `[READY]`), `.shell/stdin` (interactive prompt input), and `.shell/interrupt` (`Ctrl-C` process-tree interrupt).
- **Real Gemini Connected Workspace Resolution (`workspace_resolver.py`)**
  - Automatically reads `%LOCALAPPDATA%\Gemini\connected_folders.json` (`byChat`) so the UI clearly separates **`c_*` Session IDs** from **user-selected Gemini Workspace Paths** (displaying empty when no folder is connected rather than internal temp paths), and aligns default `cwd`, file access roots, and AI review context with your connected project folders.

### 2. Four-Layer Command Security Governance (`policy_engine.py` + `auto_reviewer.py` + `gui_console.py`)

Every command from `.shell`, `run_command`, and `ask`-mode external `mcp_call` passes through four defense layers:

1. **Hard Command Redlines (Highest-Priority Block)**
   - Recursively peels command wrappers (`cmd /c`, `powershell -c / -EncodedCommand` Base64, `bash -c`, `python -c`, `node -e`), unescapes `cmd.exe` caret (`^`) obfuscation (e.g. `f^o^r^m^a^t`), and splits quote-aware compound segments (`&`, `&&`, `||`, `;`, `|`).
   - Ships with 13 built-in destructive system redlines (`format`, `diskpart`, `bcdedit`, `mkfs`, `cipher /w`, `vssadmin/wbadmin delete`, `shutdown/reboot`, `reg delete/import/save`, recursive root/system deletions) plus custom GUI rules. **Unbypassable** even under `allow_all` or AI Auto-Review.
2. **Segment-Verified Command Whitelist & Session Grants**
   - Supports permanent `prefix` (token-boundary), `exact`, and `regex` rules plus temporary `session` grants.
   - Compound commands (`A & B`) auto-pass **only** when every segment matches the whitelist with no shell redirections (`>` / `<`) or command substitutions; prevents broad interpreters (`cmd`, `powershell`, `python`, `node`) from being accidentally saved as wildcard prefixes.
3. **AI Auto-Review ("Guardian Reviewer")**
   - Modes: `off`, `strict` (auto-approves `low`-risk read-only checks only), and `balanced` (auto-approves routine `low`/`medium` dev/test commands, escalates high-risk or ambiguous commands) with custom user policy notes.
   - Native stdlib support for **OpenAI-compatible**, **Anthropic Messages**, and **Google Gemini** APIs; API keys are isolated in `.auto_review_secret.json`.
   - **Hard Code Guardrails**: Zero-tool single-turn JSON judgment with untrusted command isolation; any static high-risk trait or `high` model risk rating forcibly downgrades `approve` to `escalate` (human GUI popup); timeouts or errors always fail-safe to human popup.
4. **Daily Command & MCP Audit Logs + User-Home Storage (`audit_logger.py`)**
   - **Unified User-Home Data Directory**: Stores all configuration (`config.json`), isolated secrets (`.auto_review_secret.json`, `.mcp_secrets.json`), and daily audit logs in `%USERPROFILE%\.gemini-desktop-bridge` (right beside `%USERPROFILE%\.gemini`), automatically migrating legacy config files from the app folder on first run.
   - **Daily Rotation & 180-Day Retention**: Records every command decision/execution (`logs/commands/YYYY-MM-DD.jsonl`) and MCP request/tool call (`logs/mcp/YYYY-MM-DD.jsonl`) in structured JSONL with automatic secret redaction and automatic cleanup capped at **180 days (half a year)**.
5. **Bilingual High-DPI 7-Tab Guardian Console, System Tray & Topmost Approval Popup**
   - **Automatic OS Display Language Sync (`i18n.py`)**: Automatically displays in **English** or **Simplified Chinese** following your system UI language in real time (optional override via `GDB_LANG=en|zh`).
   - **System Tray (Notification Area) Integration (`tray_icon.py`)**: Minimizing the window retracts it cleanly into the Windows system tray rather than cluttering the taskbar. Clicking the close (`X`) button prompts whether to **Minimize to Tray** or **Exit Application** with a **"Remember my choice"** checkbox (resettable anytime from the footer badge or tray right-click menu).
   - Topmost bottom-right approval card (`Allow Once` / `Allow Session` / `Whitelist` / `Deny`) with bottom-anchored action buttons and dynamic minimum sizing so buttons never clip — continuing to pop up reliably even while minimized to the system tray.
   - 7-tab management console with High-DPI scaling awareness: **Monitor & Sessions**, **Pending Queue**, **Command Redlines** (with interactive Sandbox Tester), **Command Whitelist**, **AI Auto-Review**, **MCP Services** (with Claude Desktop / Cursor `mcpServers` JSON paste-import, `.mcp_secrets.json` credential isolation, and live Tool Inspector sandbox), and **Audit Logs** (browse daily Command & MCP audit records, filter by date/keyword, inspect JSON details, or open `%USERPROFILE%\.gemini-desktop-bridge`).

## Installation & Standalone EXE Build

### Option 1: Build or Run Standalone Single-File `GeminiDesktopBridge.exe`

The compiled `GeminiDesktopBridge.exe` bundles Python, Tkinter GUI, and Windows ConPTY native binaries into a single dependency-free executable:

```cmd
:: Build standalone single-file EXE (outputs to dist\GeminiDesktopBridge.exe and copies to root)
build_exe.bat
```

### Option 2: Run from Python Source (Python 3.10+)

Core modules and GUI use only the Python standard library; optional `pywinpty` enables native Windows ConPTY:

```cmd
pip install -r requirements.txt
if not exist config.json copy config.example.json config.json

:: Launch daemon (automatically prefers GeminiDesktopBridge.exe if present, else pythonw)
start_daemon.bat

:: Or run directly from Python source
python daemon.py --replace

:: Headless console mode / one-shot protocol seeding
python daemon.py --no-gui --replace
python daemon.py --seed --once
```

## Automated Tests

All four self-contained test suites use isolated temporary directories and never touch real `%USERPROFILE%\.gemini` sessions:

```cmd
python -m py_compile audit_logger.py tray_icon.py i18n.py workspace_resolver.py mcp_manager.py policy_engine.py auto_reviewer.py gui_console.py daemon.py bridge.py interactive_shell.py build_exe.py
python test_roundtrip.py
python test_interactive.py
python test_daemon_policy.py
python test_mcp_gui.py
```

## Project Structure

```text
gemini-desktop-bridge/
  daemon.py               # Unified single-process daemon entry (MCP + ConPTY + GUI)
  gui_console.py          # Bilingual High-DPI 7-tab Tkinter console, close dialog & approval popup
  audit_logger.py         # Daily JSONL Command & MCP audit logger (max 180-day retention, secret redaction)
  tray_icon.py            # Pure-stdlib Win32 system tray (notification area) icon & context menu
  i18n.py                 # System display language detector & English / Chinese UI dictionary
  workspace_resolver.py   # Maps c_* sessions to real folders in Gemini connected_folders.json
  mcp_manager.py          # Dual-transport MCP manager (stdio Keep-Alive + Streamable HTTP + secrets)
  policy_engine.py        # Wrapper peeling, hard redlines, segment whitelist & ticket queue
  auto_reviewer.py        # Multi-protocol AI Guardian Auto-Review & fail-safe guardrails
  bridge.py               # .mcp file side-channel executor & dynamic mcp_catalog projection
  interactive_shell.py    # .shell persistent ConPTY terminal engine
  mcp_stdio_client.py     # Pure-stdlib one-shot stdio MCP client
  build_exe.py            # Pure-stdlib multi-size .ico generator & PyInstaller single-EXE builder
  build_exe.bat           # One-click Windows standalone EXE build script
  start_daemon.bat        # One-click Windows launcher with automatic old-process takeover
  config.example.json     # Sanitized configuration template
  requirements.txt        # Optional runtime dependencies (pywinpty)
  README.md               # English documentation (default)
  README.zh-CN.md         # Simplified Chinese documentation
  LICENSE                 # MIT License
```

## Friendly Links

- [LINUX DO](https://linux.do/) — Where possible begins. 真诚、友善、团结、专业，共建你我引以为荣之社区。
