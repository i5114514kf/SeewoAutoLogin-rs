# SeewoAutoLogin（Rust 重写）开发规划

## 1. 目标与约束（已对齐）

| 项 | 结论 |
|---|---|
| 性能 | 最高优先：单进程、原生 UI（Slint 软件渲染）、无 WebView2 |
| 界面 | 简洁：账号管理 / 设置 / 关于，无动画、无粒子、无毛玻璃 |
| 数据 | 可以全新开始，不与 C# 版配置兼容（数据目录 `%LOCALAPPDATA%\SeewoAutoLogin\rs`） |
| 范围 | 核心先行：账号登录 + 托盘 + 悬浮窗 + 自启 + SSO；Win7 不做（留给 C# 分支） |
| 云端 | 新增：Cloudflare Worker + KV 账号池，新设备拉取合并；校内传播，不做复杂安全 |

## 2. 目录结构

```
SeewoAutoLogin-rs/
  Cargo.toml            slint 1.19（software renderer）+ reqwest + tokio
  build.rs              slint_build::compile("ui/app.slint") + windres 资源（图标/版本）
  ui/app.slint          主窗口（账号 / 设置 / 关于 / 云端 / 添加账号弹窗）
  ui/overlay.slint      悬浮窗（未加入列表账号）
  ui/app-icon.png       窗口图标
  res/app.rc            图标与版本信息
  src/
    main.rs             启动、UAC 提权、事件循环、UI 回调接线
    config.rs           Config / Account，原子写 + 损坏备份
    dpapi.rs            Windows DPAPI 密码加解密（CryptProtectData）
    logger.rs           Logs/app.log
    auth.rs             登录 / 用户信息 / token 校验与换发 / 保活与轮换逻辑
    qr.rs               扫码登录（创建会话、轮询）
    sso.rs              SSO 网关纯逻辑（路由、CORS、限流、账号登录）
    sso_server.rs       本地 SSO HTTP 网关（TcpListener，127.0.0.1:24300，端口回退 24301-24309）
    hosts.rs            hosts 文件映射管理（local.id.seewo.com -> 127.0.0.1）
    keepalive.rs        后台会话保活（20s 后首轮，之后每 5 分钟）
    cloud.rs            云端账号池：拉取、解析、合并、缓存
    elevation.rs        管理员权限检测与 UAC 提权重启
    autostart.rs        开机自启（计划任务 / HKCU\...\Run，--minimized）
    seewo.rs            希沃进程/主窗口发现（Toolhelp + EnumWindows）
    overlay.rs          悬浮窗跟随（SetWinEventHook 事件驱动）
    tray.rs             托盘图标 + 菜单 + 气泡
  worker/
    worker.js           Cloudflare Worker（GET/POST /api/pool，KV）
    wrangler.toml       部署配置
    README.md           部署步骤
  dist/                 发布产物（SeewoAutoLogin.exe）
  docs/PLAN.md          本文件
```

## 3. 模块设计要点

- **UI**：Slint 单窗口；所有网络/进程/登录工作放在后台线程，UI 线程用 `Timer` 轮询 channel 结果，不阻塞渲染。
- **登录**：`SeewoAuthService::login_async`（密码 MD5 + 设备头），后台 current_thread tokio runtime。
- **云端账号池**：`GET /api/pool` → `{version, updated_at, accounts:[{name,username,password}]}`；本地按 `username` 去重合并，新账号 `source = "cloud"`；网络失败回退本地缓存 `cloud-cache.json`。
- **托盘**：隐藏窗口 + `Shell_NotifyIconW`；左键显示主窗口，右键菜单（打开主窗口 / 显示悬浮窗 / 退出程序）。
- **自启**：管理员下 `schtasks /Create /TN SeewoAutoLogin /TR "<exe> --minimized" /SC ONLOGON /RL HIGHEST /F`（开机免 UAC）；非管理员回退 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`。
- **提权**：非管理员启动时 `ShellExecuteW("runas", <exe>, "--elevated")` 重启自身；拒绝 UAC 以降级模式继续（SSO 网关不可用）。
- **悬浮窗**：`SetWinEventHook` 监听希沃主窗口位置/显隐/前台事件，`SetWindowPos` 跟随；dwmapi 动态加载；点击账号置顶并保存、刷新希沃。
- **SSO 网关**：`TcpListener` 绑定 `127.0.0.1:24300`（占用则回退 24301–24309），确保 hosts 映射后希沃客户端 `local.id.seewo.com` 命中本地网关；登录限流 120 次/分钟、失败冷却 60 秒。

## 4. 里程碑

| 阶段 | 内容 | 状态 |
|---|---|---|
| M0 | 骨架：Cargo、slint 页面、config、logger | ✅ |
| M1 | 账号增删、云端设置 UI、构建脚本 | ✅ |
| M2 | 密码加密存储（DPAPI） | ✅ |
| M3 | 认证移植：auth / qr / sso + 登录按钮接线 + SSO 监听器（hosts + TcpListener） | ✅ |
| M4 | 托盘 / 开机自启（计划任务 + Run）/ `--minimized` / UAC 提权 | ✅ |
| M4b | 悬浮窗（overlay.slint + Overlay::start 接线） | ✅ |
| M5 | 保活 / 账号轮换 / 定时刷新（keepalive 后台循环） | ✅ |
| M6 | 云端账号池（worker + cloud.rs + UI） | ✅ |
| M7 | 打包：Release 构建、图标、版本信息、README | ✅ |

## 5. 性能验收

- 冷启动 < 300ms，常驻内存 < 40MB（debug 实测 36MB，release 目标 ≤ 20MB）
- 空闲 CPU ≈ 0%（事件驱动，无轮询）
- Release：`lto = "fat"`、`codegen-units = 1`、`panic = "abort"`、`strip = true`

## 6. 待办清单

全部完成：

1. ~~悬浮窗 Slint 窗口 + `Overlay::start` 接线~~ ✅
2. ~~SSO 本地 HTTP 监听器 + hosts 映射~~ ✅
3. ~~密码 DPAPI 加密~~ ✅
4. ~~保活循环~~ ✅
5. ~~登录 token 持久化与重启恢复~~ ✅
6. ~~Release 构建 + 图标 + 版本信息~~ ✅
7. ~~`[AUTHOR_NAME]` 占位符替换为真实作者名~~（i5114514kf）✅

后续可选：云端账号池客户端上传按钮（当前用 `worker/README.md` 的 curl 上传）。
