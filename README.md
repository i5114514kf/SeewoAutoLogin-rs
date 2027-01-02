# SeewoAutoLogin（Rust 重写）

希沃自动登录工具的 Rust 原生重写版：Slint 软件渲染 UI、单进程、无 WebView2 / .NET 依赖，内置 SSO 本地网关、悬浮窗、托盘与云端账号池。

- 原作者（上游项目）：Pro-Qin — https://github.com/Pro-Qin/SeewoAutoLogin
- Rust 重写作者：i5114514kf — https://github.com/i5114514kf/SeewoAutoLogin-rs
- 开源协议：GNU General Public License v3.0（GPL-3.0），见 [LICENSE](LICENSE)

## 下载

最新版本见 [GitHub Releases](https://github.com/i5114514kf/SeewoAutoLogin-rs/releases)（Windows 10/11 x64），提供两个版本：

| 文件 | 说明 |
|---|---|
| `SeewoAutoLogin.exe` | 单文件绿色版，双击即用 |
| `SeewoAutoLogin-Setup-0.1.0.exe` | 安装包：默认安装到当前用户目录 `%LOCALAPPDATA%\Programs\SeewoAutoLogin`，创建开始菜单与桌面快捷方式，可选「开机自动启动（最小化到托盘）」，可在「设置 → 应用」中卸载；配置文件保存在 `%LOCALAPPDATA%\SeewoAutoLogin\rs`，卸载不会删除 |

## 功能

- 账号管理：添加 / 删除 / 切换账号，密码用 Windows DPAPI 加密保存（`CryptProtectData`），配置原子读写
- 希沃快捷登录：本地 SSO 网关（`127.0.0.1:24300`，必要时自动写入 hosts `local.id.seewo.com -> 127.0.0.1`），希沃白板可直接拉取账号列表
- 扫码登录 / 密码登录 / Token 换发与保活（后台自动刷新会话）
- 悬浮窗：超过 6 个账号时在主界面旁显示未加入列表的账号，点击即置顶并刷新希沃
- 系统托盘：显示/隐藏主窗口、显示/隐藏悬浮窗、退出；点主窗口 X 只隐藏主窗口继续后台运行，退出只能从托盘菜单「退出」
- 开机自启（管理员优先创建最高权限计划任务，开机免 UAC；非管理员回退注册表 `Run`）
- 启动时自动 UAC 提权重启（SSO 网关写 hosts / 监听端口需要管理员权限；拒绝 UAC 可降级运行）
- 云端账号池：Cloudflare Workers + KV 账号池，默认地址写死为 `https://seewo.510902.xyz/api/pool`（设置页仍可改），客户端可拉取（立即同步 / 启动自动同步）和上传（「上传到云端」，Worker 配置了 `ADMIN_TOKEN` 时填写「管理令牌」），部署见 `worker/README.md` 与 `worker/deploy.ps1`
- 深色界面（Slint 控件统一深色配色）；关于页附 GitHub 仓库链接，可点击打开

## 目录

| 路径 | 说明 |
|---|---|
| `ui/app.slint` | 主界面（Slint） |
| `ui/overlay.slint` | 悬浮窗（Slint） |
| `src/main.rs` | 程序入口与界面绑定 |
| `src/config.rs` | 配置模型与原子读写（`%LOCALAPPDATA%\SeewoAutoLogin\rs\config.json`） |
| `src/dpapi.rs` | DPAPI 密码加解密 |
| `src/auth.rs` / `src/qr.rs` / `src/sso.rs` | 希沃认证、扫码、SSO 协议逻辑 |
| `src/sso_server.rs` | 本地 SSO HTTP 网关（`local.id.seewo.com:24300`） |
| `src/hosts.rs` | hosts 文件映射管理 |
| `src/keepalive.rs` | 会话保活 |
| `src/overlay.rs` | 悬浮窗定位与显示控制 |
| `src/seewo.rs` | 希沃主窗口 / 可执行文件定位 |
| `src/tray.rs` | 系统托盘图标与菜单 |
| `src/elevation.rs` | 管理员权限检测与 UAC 提权重启 |
| `src/autostart.rs` | 开机自启（计划任务 / 注册表 `Run`） |
| `src/cloud.rs` | 云端账号池客户端 |
| `src/logger.rs` | 日志（`%LOCALAPPDATA%\SeewoAutoLogin\rs\Logs\app.log`） |
| `res/app.rc` | 图标与版本信息资源 |
| `worker/` | 云端账号池（Cloudflare Workers + KV，见 `worker/README.md`） |
| `installer/` | Inno Setup 安装包脚本（`setup.iss` + 简体中文语言文件） |

## 构建

环境要求：Rust 工具链 + MinGW-w64（GNU 工具链需要 `dlltool.exe` / `windres.exe`，把 `mingw64\bin` 加入 `PATH`；MSVC 工具链无需额外配置）。

```bash
cargo build --release
```

产物：`target\release\SeewoAutoLogin.exe`（已嵌入图标与版本信息；`Cargo.toml` 的 release profile 开启 LTO、`codegen-units = 1`、`panic = "abort"`、`strip = true`）。

安装包：安装 [Inno Setup 6](https://jrsoftware.org/isinfo.php) 后，把 `dist\SeewoAutoLogin.exe` 就位，再执行：

```powershell
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" installer\setup.iss
```

输出 `dist\SeewoAutoLogin-Setup-<版本>.exe`。

运行时：首次启动会弹出 UAC 提权请求（SSO 快捷登录需要管理员权限）；「开机自启」在管理员下创建登录触发的最高权限计划任务，开机免 UAC。

## 许可

本项目是 [Pro-Qin/SeewoAutoLogin](https://github.com/Pro-Qin/SeewoAutoLogin) 的衍生作品（Rust 重写），遵循上游相同的 GNU General Public License v3.0（GPL-3.0）开源协议。`LICENSE` 文件为上游仓库的 GPL-3.0 许可证全文；再分发、修改或发布二进制时须遵守 GPL-3.0 的条款（保留版权与许可声明、公开对应源代码等）。
