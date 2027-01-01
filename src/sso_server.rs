//! SSO 本地网关 HTTP 监听层（std::net TcpListener + 手写极简 HTTP/1.1 解析）。
//!
//! 移植自 C# `Core/SeewoSsoGateway.cs` 的监听与启动部分，路由判定 / 响应构造 / 登录流程
//! 复用 [`crate::sso`]（`evaluate_request`、`SsoGatewayRuntime`、`SsoHttpResponse` 等）与
//! [`crate::auth`] 的纯逻辑。
//!
//! 主要行为（与 C# 对应）：
//! - 只监听 `127.0.0.1`，首选端口 24300，被占用时依次尝试 24301..=24309；
//! - 启动前确保 hosts 中 `local.id.seewo.com -> 127.0.0.1` 映射（[`crate::hosts`]）；
//! - 24300 被希沃 `EasiAgent.exe`（路径以 `\Seewo\EasiAgent\EasiAgent.exe` 结尾，忽略大小写）
//!   占用时：通过 [`ConfirmStopFn`] 回调询问用户 → 同意则结束该进程并等待最多 15 秒 → 重新绑定；
//!   其它程序占用 / 用户拒绝 / 无法结束则改用备用端口（备用端口仍失败则返回错误）；
//! - 请求处理顺序：每 IP 限流（120 次/60 秒）→ 仅回环来源 → Host 白名单 → CORS/Origin →
//!   OPTIONS 预检 → 路由（GET/POST/DELETE 见 [`crate::sso::resolve_route`]）；
//! - 响应：`HTTP/1.1`、`Content-Type: application/json; charset=utf-8`（空 body 的预检响应除外）、
//!   `Content-Length`、`Connection: close`；CORS 头由 [`crate::sso::SsoHttpResponse`] 统一提供。
//!
//! `EasiAgent.exe` 的查找/结束使用 Win32 API（Toolhelp 快照 + `QueryFullProcessImageNameW` +
//! `TerminateProcess`），与 [`crate::seewo`] 相同用 `#[link(name = "kernel32")]` 直接 FFI，
//! 不引入新 crate。

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::auth::SeewoAccount;
use crate::config::{Account, Config};
use crate::logger;
use crate::sso::{
    evaluate_request, extract_path, http_error, http_list_accounts, http_ok, is_allowed_host,
    preflight_response, SsoDecision, SsoGatewayRuntime, SsoHttpResponse, SsoRateLimiter,
    SsoRequestMeta, SsoRoute, ERR_FORBIDDEN_ORIGIN, ERR_FORBIDDEN_REMOTE, ERR_NOT_FOUND,
    ERR_TOO_MANY_REQUESTS, ERR_USER_NOT_FOUND, MAX_VISIBLE_ACCOUNTS, SSO_ALLOWED_HEADERS,
    SSO_ALLOWED_METHODS, SSO_EXPECTED_PORT, SSO_FALLBACK_PORT_END, SSO_FALLBACK_PORT_START,
    SSO_RATE_LIMIT_PER_MINUTE,
};

// ===========================================================================
// 常量
// ===========================================================================

/// 监听地址：仅本机回环。
const LISTEN_HOST: &str = "127.0.0.1";
/// 首选端口（希沃固定请求的端口）。
const PREFERRED_PORT: u16 = SSO_EXPECTED_PORT;
/// 备用端口范围首尾。
const FALLBACK_PORT_FIRST: u16 = SSO_FALLBACK_PORT_START;
const FALLBACK_PORT_LAST: u16 = SSO_FALLBACK_PORT_END;
/// 受信任的希沃 EasiAgent 路径后缀（C# `TrustedEasiAgentSuffix`）。
const TRUSTED_EASI_AGENT_SUFFIX: &str = r"\Seewo\EasiAgent\EasiAgent.exe";
/// EasiAgent 进程映像文件名（Toolhelp `szExeFile`，忽略大小写比较）。
const EASI_AGENT_EXE_NAME: &str = "EasiAgent.exe";
/// 结束 EasiAgent 后等待端口释放的最长秒数（C# 15 秒）。
const EASI_AGENT_RELEASE_WAIT_SECS: u64 = 15;
/// 等待 EasiAgent 进程退出的毫秒数（C# `WaitForExit(5000)`）。
const EASI_AGENT_EXIT_WAIT_MS: u32 = 5000;
/// 轮询端口是否释放的间隔（C# `Thread.Sleep(500)`）。
const EASI_AGENT_POLL_MS: u64 = 500;
/// 交接（结束 EasiAgent）最多尝试绑定的轮数（C# `maxRounds = 3`）。
const HANDOFF_MAX_ROUNDS: usize = 3;

/// 请求头最大字节数（超过则拒绝，避免无界读取）。
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 请求体最大字节数（本网关不消费请求体，仅做限制并读掉）。
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// 单连接读写超时（秒）。
const IO_TIMEOUT_SECS: u64 = 10;

/// 来源日志 / 每个用户"收到请求"日志的节流间隔（C# 60 秒）。
const SSOLOGIN_LOG_INTERVAL_SECS: u64 = 60;
/// 配置保存节流间隔（C# `ThrottledSaveConfig` 5 秒）。
const SAVE_CONFIG_THROTTLE: Duration = Duration::from_secs(5);

// ===========================================================================
// 回调类型与回调集合
// ===========================================================================

/// 询问用户是否结束占用端口的 EasiAgent：参数为 `(pid, exe 完整路径)`，返回 true 表示同意。
///
/// 由 main.rs 接线（可弹窗询问；无界面场景可返回 false）。回调在监听线程/启动线程里同步调用，
/// 内层 catch_unwind 已把 panic 当作"拒绝"处理。
pub type ConfirmStopFn = Box<dyn Fn(u32, &str) -> bool + Send + Sync>;

/// 取当前配置（返回共享句柄；服务器会在登录成功时锁定它并写回 token / user_info）。
pub type GetConfigFn = Arc<dyn Fn() -> Arc<Mutex<Config>> + Send + Sync>;
/// 取"可见账号"列表（C# `GetVisibleAccounts`；默认实现返回配置里的全部账号的副本）。
pub type GetVisibleAccountsFn = Arc<dyn Fn() -> Vec<Account> + Send + Sync>;
/// 登录成功后的回调（参数是服务器已更新 token / user_info 的账号副本）。
pub type OnLoginSuccessFn = Arc<dyn Fn(&mut Account) + Send + Sync>;
/// 扫码 token 换发成功后的回调（参数：账号副本、新的 token）。
pub type OnQrTokenValidatedFn = Arc<dyn Fn(&mut Account, &str) + Send + Sync>;
/// 请求服务器把当前配置落盘（C# `SaveConfig` / `ThrottledSaveConfig`）。
pub type SaveConfigFn = Arc<dyn Fn() + Send + Sync>;

/// 网关对宿主（main.rs）的全部依赖。全部通过回调注入，不依赖 Slint / UI。
///
/// 回调契约：
/// - 服务器**不会**在持有 `get_config()` 返回的 `Mutex<Config>` 锁时调用任何回调，因此回调内部
///   可以安全地再次 lock 同一把锁（例如 `save_config` 里 `cfg.lock().save(dir)`）；
/// - `on_qr_token_validated` / `on_login_success` 收到的是账号副本：服务器已把新 token 与
///   `user_info` 写回共享配置之后才调用它们，用于通知界面或更新外部存储（如扫码凭据库）；
/// - `save_config` 会被限流（列表请求最多每 5 秒一次）；登录成功后立即调用一次（不限流）。
pub struct SsoServerCallbacks {
    pub get_config: GetConfigFn,
    pub get_visible_accounts: GetVisibleAccountsFn,
    pub on_login_success: OnLoginSuccessFn,
    pub on_qr_token_validated: OnQrTokenValidatedFn,
    pub save_config: SaveConfigFn,
    pub confirm_stop_easi_agent: ConfirmStopFn,
}

// ===========================================================================
// SsoServer（对外入口）
// ===========================================================================

/// 运行中的 SSO 本地网关。`stop()` / `Drop` 会停止监听线程（不等待在途连接线程结束）。
pub struct SsoServer {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl SsoServer {
    /// 启动网关：校验/修复 hosts 映射 → 绑定 24300（或交接 EasiAgent）/ 备用端口 → 起监听线程。
    ///
    /// 返回 `Err` 时错误文案可直接展示给用户（中文，照 C# 风格）。
    pub fn start(callbacks: SsoServerCallbacks) -> Result<SsoServer, String> {
        // 1) hosts 映射（失败直接终止，文案照 C#）
        if let Err(err) = crate::hosts::ensure_loopback_mapping() {
            let msg = format!(
                "无法将 {} 映射到 127.0.0.1（hosts 写入失败：{err}）。请以管理员权限运行本程序。",
                crate::hosts::HOST_NAME
            );
            logger::error(&format!("[ERROR] SSO 网关启动失败：{msg}"));
            return Err(msg);
        }

        // 2) 绑定端口
        let (listener, port) = bind_preferred_or_fallback(&callbacks)?;

        // 3) 异步运行时（current_thread；只在处理登录请求时 block_on，不引入 rt-multi-thread）
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("SSO 网关启动失败：创建异步运行时失败（{e}）"))?;
        let tokio_rt = Arc::new(tokio_rt);

        let state = Arc::new(Mutex::new(ServerState::new(callbacks)));
        let stop_flag = Arc::new(AtomicBool::new(false));

        // 4) 监听线程
        let accept_thread = {
            let listener_owned = listener;
            let stop_flag_clone = stop_flag.clone();
            let state_clone = state.clone();
            let rt_clone = tokio_rt.clone();
            thread::Builder::new()
                .name("sso-gateway".to_string())
                .spawn(move || accept_loop(listener_owned, port, stop_flag_clone, state_clone, rt_clone))
                .map_err(|e| format!("SSO 网关启动失败：创建监听线程失败（{e}）"))?
        };

        logger::info(&format!("SSO 网关已启动: http://localhost:{port}"));
        Ok(SsoServer {
            port,
            stop_flag,
            accept_thread: Mutex::new(Some(accept_thread)),
        })
    }

    /// 实际监听的端口（24300 或 24301..=24309）。
    pub fn port(&self) -> u16 {
        self.port
    }

    /// 停止网关：置停止标志 + 自连接唤醒 accept + join 监听线程。
    ///
    /// 可重复调用；不等待在途连接线程结束（它们会在当前请求处理完后退出）。
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // 自连接唤醒阻塞在 accept 的监听线程
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        let handle = self
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for SsoServer {
    fn drop(&mut self) {
        self.stop();
    }
}

// ===========================================================================
// 启动期：端口绑定 / EasiAgent 交接
// ===========================================================================

enum AttemptOutcome {
    /// 绑定成功。
    Bound(TcpListener),
    /// 以当前权限无法监听（需要管理员权限）——文案已按 C# 生成。
    AccessDenied(String),
    /// 绑定失败（端口占用等），附带最后一次错误。
    Failed(String),
}

/// 首选 24300（允许交接 EasiAgent）→ 失败则尝试 24301..=24309（不允许交接）。
fn bind_preferred_or_fallback(
    callbacks: &SsoServerCallbacks,
) -> Result<(TcpListener, u16), String> {
    match try_start_at_port(PREFERRED_PORT, true, callbacks) {
        AttemptOutcome::Bound(listener) => Ok((listener, PREFERRED_PORT)),
        AttemptOutcome::AccessDenied(msg) => Err(msg),
        AttemptOutcome::Failed(preferred_error) => {
            // 端口其实没在监听（不是被占用，而是其它绑定错误）→ 直接报错
            if !is_port_listening(PREFERRED_PORT) {
                let msg = format!(
                    "SSO 网关启动失败：无法监听 127.0.0.1:{PREFERRED_PORT}（{preferred_error}）"
                );
                logger::error(&format!("[ERROR] {msg}"));
                return Err(msg);
            }
            // 仍被占用且是受信任的 EasiAgent → 交给用户处理（照 C# 文案）
            if let Some((pid, _path)) = find_trusted_easi_agent() {
                let msg = format!(
                    "希沃 EasiAgent（pid={pid}）仍占用端口 {PREFERRED_PORT}，SSO 快捷登录无法生效。请允许结束 EasiAgent，或先退出希沃白板后点击「一键修复」。"
                );
                logger::warn(&msg);
                return Err(msg);
            }
            // 被其它程序占用 → 依次尝试备用端口
            let mut last_error = preferred_error;
            for port in FALLBACK_PORT_FIRST..=FALLBACK_PORT_LAST {
                match try_start_at_port(port, false, callbacks) {
                    AttemptOutcome::Bound(listener) => {
                        logger::warn(&format!(
                            "[WARN] 首选端口 {PREFERRED_PORT} 被其它程序占用，SSO 网关已改用 {port}；希沃固定请求 {PREFERRED_PORT}，在其被释放前不会出现快捷登录入口。"
                        ));
                        return Ok((listener, port));
                    }
                    AttemptOutcome::AccessDenied(msg) => return Err(msg),
                    AttemptOutcome::Failed(e) => last_error = e,
                }
            }
            let msg = format!(
                "SSO 网关启动失败：端口 {PREFERRED_PORT}~{FALLBACK_PORT_LAST} 均不可用。最后一次错误：{last_error}"
            );
            logger::error(&format!("[ERROR] {msg}"));
            Err(msg)
        }
    }
}

/// 在指定端口上尝试监听（C# `TryStartAtPort`）。
///
/// `allow_handoff = true` 时，端口被占用会：询问用户（[`ConfirmStopFn`]）→ 结束受信任的 EasiAgent
/// → 最长等待 15 秒 → 重新尝试绑定，最多 3 轮。
fn try_start_at_port(port: u16, allow_handoff: bool, callbacks: &SsoServerCallbacks) -> AttemptOutcome {
    let max_rounds = if allow_handoff { HANDOFF_MAX_ROUNDS } else { 1 };
    let mut user_approved = false;
    let mut last_error = String::from("未知错误");

    for round in 1..=max_rounds {
        match TcpListener::bind((LISTEN_HOST, port)) {
            Ok(listener) => return AttemptOutcome::Bound(listener),
            Err(e) => {
                let err_text = e.to_string();
                last_error = err_text.clone();

                if is_access_denied(&e) {
                    logger::error(&format!(
                        "[ERROR] SSO 网关无法监听端口 {port}：拒绝访问（需要管理员权限）"
                    ));
                    return AttemptOutcome::AccessDenied(format!(
                        "以当前权限无法监听本地 SSO 网关（拒绝访问，端口 {port}）。请以管理员身份重新运行本程序。"
                    ));
                }
                if !allow_handoff || !is_port_listening(port) {
                    return AttemptOutcome::Failed(err_text);
                }

                logger::warn(&format!(
                    "SSO 网关端口 {port} 已被占用（第 {round}/{max_rounds} 轮）"
                ));

                // 首次占用：询问用户并结束 EasiAgent
                if !user_approved {
                    match ask_to_stop_easi_agent(port, callbacks) {
                        Ok(()) => user_approved = true,
                        Err(reason) => {
                            logger::warn(&reason);
                            return AttemptOutcome::Failed(err_text);
                        }
                    }
                }

                // 等待端口释放：最多 15 秒，每 500ms 检查一次，仍被占用则再结束一次 EasiAgent
                let deadline = Instant::now() + Duration::from_secs(EASI_AGENT_RELEASE_WAIT_SECS);
                while Instant::now() < deadline && is_port_listening(port) {
                    if let Some((pid, _path)) = find_trusted_easi_agent() {
                        logger::info(&format!("端口 {port} 仍被占用，结束希沃 EasiAgent; pid={pid}"));
                        if let Err(stop_error) = stop_trusted_easi_agent() {
                            logger::warn(&format!("结束希沃 EasiAgent 失败: {stop_error}"));
                        }
                    }
                    thread::sleep(Duration::from_millis(EASI_AGENT_POLL_MS));
                }

                if !is_port_listening(port) {
                    logger::info(&format!("端口 {port} 已释放，重新尝试绑定"));
                    continue;
                }
                logger::warn(&format!(
                    "[WARN] 端口 {port} 等待 {EASI_AGENT_RELEASE_WAIT_SECS} 秒后仍被占用"
                ));
            }
        }
    }

    AttemptOutcome::Failed(last_error)
}

/// 询问用户是否结束占用端口的 EasiAgent；同意则结束进程。失败返回可直接记日志的原因（照 C#）。
fn ask_to_stop_easi_agent(port: u16, callbacks: &SsoServerCallbacks) -> Result<(), String> {
    let Some((pid, path)) = find_trusted_easi_agent() else {
        return Err(format!(
            "端口 {port} 被其它程序占用（未发现希沃 EasiAgent），将尝试使用备用端口"
        ));
    };

    let approved = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (callbacks.confirm_stop_easi_agent)(pid, &path)
    })) {
        Ok(v) => v,
        Err(_) => {
            logger::warn("询问是否结束 EasiAgent 失败: 回调发生 panic");
            false
        }
    };
    if !approved {
        return Err(format!(
            "用户未同意结束希沃 EasiAgent(pid={pid})，将尝试使用备用端口"
        ));
    }

    logger::info(&format!("正在结束希沃 EasiAgent; pid={pid}"));
    match stop_trusted_easi_agent() {
        Ok(()) => Ok(()),
        Err(stop_error) => Err(format!("结束希沃 EasiAgent 失败: {stop_error}")),
    }
}

/// 错误是否属于"拒绝访问"（C# `IsAccessDenied`：ErrorCode 5 或消息含"拒绝访问"/"Access is denied"）。
fn is_access_denied(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5) {
        return true;
    }
    let text = e.to_string().to_ascii_lowercase();
    text.contains("拒绝访问") || text.contains("access is denied") || text.contains("access denied")
}

/// 端口当前是否有 TCP 监听者（回环上 connect 探测；对应 C# `IsPortListening`）。
fn is_port_listening(port: u16) -> bool {
    let targets = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
    ];
    targets
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(300)).is_ok())
}

/// 路径是否为受信任的希沃 EasiAgent（C# `IsTrustedEasiAgentPath`：全路径以
/// `\Seewo\EasiAgent\EasiAgent.exe` 结尾，忽略大小写）。
fn is_trusted_easi_agent_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let normalized = trimmed.replace('/', r"\");
    normalized
        .to_ascii_lowercase()
        .ends_with(&TRUSTED_EASI_AGENT_SUFFIX.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Win32：枚举 EasiAgent / 取 exe 路径 / 结束进程
// ---------------------------------------------------------------------------

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_TERMINATE: u32 = 0x0001;
const SYNCHRONIZE: u32 = 0x0010_0000;
const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WRONG_PATH_MSG: &str = "拒绝结束非受信任路径的 EasiAgent";

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
    fn QueryFullProcessImageNameW(
        h_process: isize,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
    fn TerminateProcess(h_process: isize, u_exit_code: u32) -> i32;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 枚举所有映像名为 `EasiAgent.exe` 的进程，返回 `(pid, 映像文件名)`。
fn enumerate_easi_agent_processes() -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == -1 || snap == 0 {
            logger::warn(&format!(
                "枚举进程失败（CreateToolhelp32Snapshot 错误码 {}）",
                std::io::Error::last_os_error()
            ));
            return out;
        }

        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;

        let mut ok = Process32FirstW(snap, &mut entry);
        while ok != 0 {
            let name = wide_to_string(&entry.sz_exe_file);
            if name.eq_ignore_ascii_case(EASI_AGENT_EXE_NAME) {
                out.push((entry.th32_process_id, name));
            }
            ok = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
    }
    out
}

/// 取进程可执行文件全路径（`QueryFullProcessImageNameW`）。
fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buf = [0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// 找第一个受信任的希沃 EasiAgent（C# `TryFindTrustedEasiAgent`）。
fn find_trusted_easi_agent() -> Option<(u32, String)> {
    for (pid, _name) in enumerate_easi_agent_processes() {
        if pid == 0 {
            continue;
        }
        if let Some(path) = process_image_path(pid) {
            if is_trusted_easi_agent_path(&path) {
                return Some((pid, path));
            }
        }
    }
    None
}

/// 结束所有受信任路径的希沃 EasiAgent，并在 5 秒内等待其退出（C# `TryStopTrustedEasiAgent`）。
fn stop_trusted_easi_agent() -> Result<(), String> {
    let candidates = enumerate_easi_agent_processes();
    if candidates.is_empty() {
        return Err("未发现正在运行的希沃 EasiAgent".to_string());
    }

    let mut last_error: Option<String> = None;
    for (pid, _name) in candidates {
        let Some(path) = process_image_path(pid) else {
            logger::warn(&format!("{WRONG_PATH_MSG}; pid={pid}"));
            continue;
        };
        if !is_trusted_easi_agent_path(&path) {
            logger::warn(&format!("{WRONG_PATH_MSG}; pid={pid}"));
            continue;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
            if handle == 0 {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                last_error = Some(format!("无法打开进程 pid={pid}（错误码 {code}）"));
                continue;
            }
            let terminated = TerminateProcess(handle, 1);
            if terminated == 0 {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                CloseHandle(handle);
                last_error = Some(format!("TerminateProcess 失败 pid={pid}（错误码 {code}）"));
                continue;
            }
            let wait = WaitForSingleObject(handle, EASI_AGENT_EXIT_WAIT_MS);
            CloseHandle(handle);
            if wait == WAIT_OBJECT_0 {
                logger::info(&format!("已结束希沃 EasiAgent; pid={pid}"));
                return Ok(());
            }
            last_error = Some("进程未在超时内退出".to_string());
        }
    }

    Err(last_error.unwrap_or_else(|| "结束希沃 EasiAgent 失败".to_string()))
}

// ===========================================================================
// 网关运行态（宿主回调 + 认证运行时 + 限流 + 日志节流）
// ===========================================================================

/// 本次登录请求的处理分支（用于决定成功后是否触发回调）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginPathKind {
    /// 扫码账号（password 为空）：换发 token。
    Qr,
    /// 密码账号但当前会话已属于该账号：复用会话，不触发 onLoginSuccess（C# 行为）。
    PasswordReuse,
    /// 密码账号走真实登录：成功后触发 onLoginSuccess。
    PasswordLogin,
}

impl LoginPathKind {
    fn classify(is_qr: bool, session_reuse: bool) -> Self {
        if is_qr {
            LoginPathKind::Qr
        } else if session_reuse {
            LoginPathKind::PasswordReuse
        } else {
            LoginPathKind::PasswordLogin
        }
    }
}

struct ServerState {
    callbacks: SsoServerCallbacks,
    /// 懒初始化：首次处理业务请求时用 `get_visible_accounts()` 构造。
    runtime: Option<SsoGatewayRuntime>,
    rate_limiter: SsoRateLimiter,
    last_save_at: Option<Instant>,
    log_last_at: HashMap<String, Instant>,
}

impl ServerState {
    fn new(callbacks: SsoServerCallbacks) -> Self {
        Self {
            callbacks,
            runtime: None,
            rate_limiter: SsoRateLimiter::new(),
            last_save_at: None,
            log_last_at: HashMap::new(),
        }
    }

    /// 取（并按需构造）认证运行时。轮换配置在 Rust 的 `Config` 里不存在，固定关闭轮换
    /// （`rotation_enabled = false`，组大小取展示上限）。
    fn runtime(&mut self) -> &mut SsoGatewayRuntime {
        if self.runtime.is_none() {
            let accounts = (self.callbacks.get_visible_accounts)();
            let seewo_accounts: Vec<SeewoAccount> =
                accounts.iter().map(seewo_account_from_config).collect();
            self.runtime = Some(SsoGatewayRuntime::new(
                seewo_accounts,
                false,
                MAX_VISIBLE_ACCOUNTS as i64,
            ));
        }
        self.runtime
            .as_mut()
            .expect("runtime 刚完成初始化，必然为 Some")
    }

    /// 用当前配置的账号列表刷新运行时账号（C# 每个请求都从 `_getConfig()` 重新取账号）：
    /// 保留运行期的扫码凭据、请求统计与保活状态，其余字段取配置最新值。
    fn sync_accounts(&mut self) {
        let fresh: Vec<Account> = (self.callbacks.get_visible_accounts)();
        let rt = self.runtime();
        let old_accounts = std::mem::take(&mut rt.accounts);
        let mut merged: Vec<SeewoAccount> = Vec::with_capacity(fresh.len());
        for f in fresh.iter() {
            let mut acc = seewo_account_from_config(f);
            if let Some(old) = old_accounts.iter().find(|a| a.id == f.id) {
                acc.qr_session_token = old.qr_session_token.clone().or(acc.qr_session_token.take());
                acc.user_info = acc.user_info.take().or_else(|| old.user_info.clone());
                acc.request_count = old.request_count;
                acc.last_request_at_utc = old.last_request_at_utc;
                acc.keep_alive = old.keep_alive.clone();
            }
            merged.push(acc);
        }
        rt.accounts = merged;
    }

    /// 限流保存配置（C# `ThrottledSaveConfig`：5 秒内只保存一次）。
    fn maybe_save_config(&mut self) {
        let now = Instant::now();
        let due = match self.last_save_at {
            Some(t) => now.duration_since(t) >= SAVE_CONFIG_THROTTLE,
            None => true,
        };
        if !due {
            return;
        }
        self.last_save_at = Some(now);
        (self.callbacks.save_config)();
    }

    /// 键控日志节流：距上次记录不足 `interval` 返回 false。
    fn log_throttled(&mut self, key: &str, interval: Duration) -> bool {
        let now = Instant::now();
        match self.log_last_at.get(key) {
            Some(t) if now.duration_since(*t) < interval => false,
            _ => {
                self.log_last_at.insert(key.to_string(), now);
                true
            }
        }
    }

    /// SSOLOGIN 来源日志（C#：每 60 秒最多一条，含截断后的 UA / Referer）。
    fn log_ssologin_source(&mut self, meta: &SsoRequestMeta, headers: &[(String, String)]) {
        if !self.log_throttled(
            "ssologin_source",
            Duration::from_secs(SSOLOGIN_LOG_INTERVAL_SECS),
        ) {
            return;
        }
        let ua = truncate_chars(header_value(headers, "user-agent").unwrap_or(""), 80);
        let referer = truncate_chars(header_value(headers, "referer").unwrap_or(""), 120);
        logger::info(&format!(
            "SSOLOGIN 来源: remote={}; ua={ua}; referer={referer}（高频请求，日志已节流为每分钟一条）",
            meta.remote_key
        ));
    }
}

/// 配置账号 → 运行时账号。
fn seewo_account_from_config(account: &Account) -> SeewoAccount {
    // 扫码账号（password 为空）用持久化 token 作为扫码会话凭据；密码账号的会话由网关内存态
    // 决定（与 C# 网关一致：密码账号不会用持久化 token 恢复会话）。
    let is_qr = account.password.is_empty();
    let qr_session_token = if is_qr && !account.token.trim().is_empty() {
        Some(account.token.clone())
    } else {
        None
    };
    SeewoAccount {
        id: account.id.clone(),
        display_name: account.display_name(),
        username: account.username.clone(),
        password: account.password.clone(),
        qr_credential_id: None,
        qr_session_token,
        user_info: account.user_info.clone(),
        request_count: 0,
        last_request_at_utc: None,
        keep_alive: Default::default(),
    }
}

// ===========================================================================
// 监听循环与连接处理
// ===========================================================================

fn accept_loop(
    listener: TcpListener,
    port: u16,
    stop_flag: Arc<AtomicBool>,
    state: Arc<Mutex<ServerState>>,
    tokio_rt: Arc<tokio::runtime::Runtime>,
) {
    logger::info(&format!("SSO 网关监听线程已启动: 127.0.0.1:{port}"));
    while !stop_flag.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let state = state.clone();
                let tokio_rt = tokio_rt.clone();
                let spawned = thread::Builder::new()
                    .name("sso-conn".to_string())
                    .spawn(move || handle_connection(stream, peer, state, tokio_rt));
                if let Err(e) = spawned {
                    logger::error(&format!("[ERROR] 启动 SSO 连接处理线程失败: {e}"));
                }
            }
            Err(e) => {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                logger::warn(&format!("SSO 网关 accept 失败: {e}"));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    logger::info("SSO 网关已停止");
}

/// 单连接处理：读请求 → 串行处理（锁住共享状态）→ 写响应 → 关闭。
fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<Mutex<ServerState>>,
    tokio_rt: Arc<tokio::runtime::Runtime>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = stream.set_nodelay(true);

    let request = match read_http_request(&mut stream) {
        Ok(req) => req,
        Err(err) => {
            logger::warn(&format!("[WARN] 读取 SSO 请求失败（{peer}）：{}", err.message));
            if err.respond {
                let resp = http_error(400, "bad_request", Some(&err.message), None);
                let _ = write_http_response(&mut stream, &resp);
            }
            return;
        }
    };

    let resp = {
        let mut guard = state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        handle_parsed_request(&mut guard, &tokio_rt, peer, &request)
    };

    if let Err(e) = write_http_response(&mut stream, &resp) {
        logger::warn(&format!("[WARN] 写入 SSO 响应失败（{peer}）：{e}"));
    }
    let _ = stream.flush();
}

// ===========================================================================
// HTTP 解析 / 序列化（纯逻辑，便于单测）
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct ParsedHttpRequest {
    method: String,
    target: String,
    /// 头名统一小写，值去首尾空白。
    headers: Vec<(String, String)>,
    /// 请求体（本网关不消费，仅读掉；保留用于调试/测试）。
    #[allow(dead_code)]
    body: Vec<u8>,
}

struct RequestReadError {
    message: String,
    /// 是否值得回一个 400。
    respond: bool,
}

/// 在缓冲区中查找请求头结束标记，返回 `(起始下标, 标记长度)`。
fn find_head_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, 2));
    }
    None
}

/// 解析请求头块（不含结束空行）。
fn parse_request_head(head: &str) -> Result<ParsedHead, String> {
    let mut lines = head.split('\n').map(|line| line.trim_end_matches('\r'));
    let Some(request_line) = lines.next() else {
        return Err("空请求".to_string());
    };
    if request_line.trim().is_empty() {
        return Err("请求行为空".to_string());
    }

    let mut parts = request_line.split(' ').filter(|p| !p.is_empty());
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        return Err(format!("请求行格式无效: {request_line}"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("请求头格式无效: {line}"));
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(format!("请求头名称为空: {line}"));
        }
        headers.push((name, value.trim().to_string()));
    }

    Ok(ParsedHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, RequestReadError> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    let (header_end, terminator_len) = loop {
        if let Some(found) = find_head_terminator(&buf) {
            break found;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(RequestReadError {
                message: format!("请求头超过 {MAX_HEADER_BYTES} 字节"),
                respond: true,
            });
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(RequestReadError {
                    message: if buf.is_empty() {
                        "连接在发送请求前已关闭".to_string()
                    } else {
                        "请求不完整（连接已关闭）".to_string()
                    },
                    respond: false,
                });
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => {
                return Err(RequestReadError {
                    message: format!("读取请求失败：{e}"),
                    respond: false,
                });
            }
        }
    };

    let head_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let head = parse_request_head(&head_text).map_err(|message| RequestReadError {
        message,
        respond: true,
    })?;

    let content_length: usize = match header_value(&head.headers, "content-length") {
        Some(value) if !value.trim().is_empty() => match value.trim().parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                return Err(RequestReadError {
                    message: format!("Content-Length 无效: {value}"),
                    respond: true,
                });
            }
        },
        _ => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(RequestReadError {
            message: format!("请求体超过 {MAX_BODY_BYTES} 字节"),
            respond: false,
        });
    }

    let body_start = header_end + terminator_len;
    let mut body: Vec<u8> = buf[body_start..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(RequestReadError {
                    message: "请求体不完整（连接已关闭）".to_string(),
                    respond: false,
                });
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) => {
                return Err(RequestReadError {
                    message: format!("读取请求体失败：{e}"),
                    respond: false,
                });
            }
        }
    }
    body.truncate(content_length);

    Ok(ParsedHttpRequest {
        method: head.method,
        target: head.target,
        headers: head.headers,
        body,
    })
}

fn reason_phrase(status_code: u16) -> &'static str {
    match status_code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

/// 把 [`SsoHttpResponse`] 序列化为 HTTP/1.1 响应字节（C# `WriteJson` + HttpListener 行为）：
/// 状态行 → 响应头（`extra_headers`：Content-Type / CORS 等）→ `Content-Length` →
/// `Connection: close` → 空行 → 正文字节（JSON；`body == None` 为空）。
fn serialize_http_response(resp: &SsoHttpResponse) -> Vec<u8> {
    let body: Vec<u8> = match &resp.body {
        Some(value) => serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        None => Vec::new(),
    };

    let mut head = String::with_capacity(256);
    head.push_str(&format!(
        "HTTP/1.1 {} {}\r\n",
        resp.status_code,
        reason_phrase(resp.status_code)
    ));
    for (name, value) in &resp.extra_headers {
        // 防御性跳过非法头值（含 CR/LF），避免响应头注入
        if value.contains('\r') || value.contains('\n') {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");

    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

fn write_http_response(stream: &mut TcpStream, resp: &SsoHttpResponse) -> std::io::Result<()> {
    let bytes = serialize_http_response(resp);
    stream.write_all(&bytes)?;
    stream.flush()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

// ===========================================================================
// 请求处理
// ===========================================================================

/// 所有业务响应（路由 / 预检）补上 C# 无条件附加的两个 CORS 头（已存在则不重复）。
fn with_cors_common_headers(resp: SsoHttpResponse) -> SsoHttpResponse {
    let mut resp = resp;
    if resp.header("Access-Control-Allow-Methods").is_none() {
        resp = resp.with_header("Access-Control-Allow-Methods", SSO_ALLOWED_METHODS);
    }
    if resp.header("Access-Control-Allow-Headers").is_none() {
        resp = resp.with_header("Access-Control-Allow-Headers", SSO_ALLOWED_HEADERS);
    }
    resp
}

fn build_meta(peer: SocketAddr, req: &ParsedHttpRequest) -> SsoRequestMeta {
    SsoRequestMeta {
        method: req.method.clone(),
        target: req.target.clone(),
        host: header_value(&req.headers, "host").map(|s| s.to_string()),
        origin: header_value(&req.headers, "origin").map(|s| s.to_string()),
        sec_fetch_site: header_value(&req.headers, "sec-fetch-site").map(|s| s.to_string()),
        remote_key: peer.ip().to_string(),
        remote_is_loopback: peer.ip().is_loopback(),
    }
}

fn handle_parsed_request(
    state: &mut ServerState,
    tokio_rt: &tokio::runtime::Runtime,
    peer: SocketAddr,
    req: &ParsedHttpRequest,
) -> SsoHttpResponse {
    let meta = build_meta(peer, req);
    let decision = evaluate_request(&meta, &state.rate_limiter);

    match decision {
        SsoDecision::Reject(resp) => {
            log_reject(&meta, peer, &resp);
            // 路由未知的 404（Host 合法）在 C# 里会带上两个通用 CORS 头（Host 拒绝 / 限流 / 跨源拒绝不会）
            let is_route_not_found = resp.status_code == 404
                && resp
                    .body
                    .as_ref()
                    .and_then(|v| v.get("message"))
                    .and_then(|v| v.as_str())
                    == Some(ERR_NOT_FOUND)
                && is_allowed_host(meta.host.as_deref().unwrap_or(""));
            if is_route_not_found {
                with_cors_common_headers(resp)
            } else {
                resp
            }
        }
        SsoDecision::Preflight { allow_origin } => {
            with_cors_common_headers(preflight_response(allow_origin))
        }
        SsoDecision::Route {
            route,
            allow_origin,
        } => {
            let allow_origin_for_panic = allow_origin.clone();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                dispatch_route(state, tokio_rt, &meta, &req.headers, route, allow_origin)
            }));
            match outcome {
                Ok(resp) => with_cors_common_headers(resp),
                Err(payload) => {
                    let detail = panic_payload_message(payload);
                    logger::error(&format!("[ERROR] SSO 网关处理请求异常: {detail}"));
                    with_cors_common_headers(http_error(
                        500,
                        "internal_error",
                        Some(&detail),
                        allow_origin_for_panic,
                    ))
                }
            }
        }
    }
}

fn panic_payload_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "未知错误".to_string()
    }
}

fn dispatch_route(
    state: &mut ServerState,
    tokio_rt: &tokio::runtime::Runtime,
    meta: &SsoRequestMeta,
    headers: &[(String, String)],
    route: SsoRoute,
    allow_origin: Option<String>,
) -> SsoHttpResponse {
    match route {
        SsoRoute::ListAccounts => handle_list_accounts(state, meta, headers, allow_origin),
        SsoRoute::AccountLogin(user_id) => {
            handle_account_login(state, tokio_rt, meta, headers, &user_id, allow_origin)
        }
        SsoRoute::Logout => state.runtime().logout_http(allow_origin),
        SsoRoute::SaveData => http_ok(allow_origin),
        SsoRoute::Preflight | SsoRoute::NotFound => http_error(404, ERR_NOT_FOUND, None, allow_origin),
    }
}

fn handle_list_accounts(
    state: &mut ServerState,
    meta: &SsoRequestMeta,
    headers: &[(String, String)],
    allow_origin: Option<String>,
) -> SsoHttpResponse {
    state.log_ssologin_source(meta, headers);
    state.sync_accounts();

    let views = state.runtime().visible_accounts();
    state.maybe_save_config();

    if state.log_throttled(
        "ssologin_list_served",
        Duration::from_secs(SSOLOGIN_LOG_INTERVAL_SECS),
    ) {
        // 轮换在 Rust 侧固定关闭（Config 无轮换字段），照 C# 非轮换分支的文案
        logger::info(&format!(
            "SSOLOGIN: 返回 {} 个账号（高频请求，日志已节流为每分钟一条）",
            views.len()
        ));
    }

    http_list_accounts(&views, allow_origin)
}

fn handle_account_login(
    state: &mut ServerState,
    tokio_rt: &tokio::runtime::Runtime,
    meta: &SsoRequestMeta,
    headers: &[(String, String)],
    user_id: &str,
    allow_origin: Option<String>,
) -> SsoHttpResponse {
    state.log_ssologin_source(meta, headers);
    if state.log_throttled(
        &format!("ssologin_user:{user_id}"),
        Duration::from_secs(SSOLOGIN_LOG_INTERVAL_SECS),
    ) {
        logger::info(&format!("SSOLOGIN/{user_id}: 收到请求"));
    }

    state.sync_accounts();

    // 定位账号、累计统计，并判断本次走哪条分支（用于决定成功后的回调）
    let located: Option<(LoginPathKind, String)> = {
        let rt = state.runtime();
        let idx = rt
            .accounts
            .iter()
            .position(|a| a.id == user_id || a.username == user_id);
        match idx {
            None => None,
            Some(i) => {
                let acc = &mut rt.accounts[i];
                acc.request_count = acc.request_count.saturating_add(1);
                acc.last_request_at_utc = Some(chrono::Utc::now());
                let is_qr = acc.password.is_empty();
                let reuse = rt.auth.session().is_session_for(acc.user_info.as_ref());
                Some((LoginPathKind::classify(is_qr, reuse), acc.id.clone()))
            }
        }
    };

    let Some((kind, rt_account_id)) = located else {
        logger::warn(&format!("SSOLOGIN/{user_id}: 账号不存在"));
        return http_error(404, ERR_USER_NOT_FOUND, None, allow_origin);
    };

    // C#：查到账号后立刻 ThrottledSaveConfig（RequestCount 变化）
    state.maybe_save_config();

    // 登录流程复用 sso.rs 的 SsoGatewayRuntime（含扫码换发 / 密码登录 / 冷却 / 会话复用）
    let resp = {
        let allow_origin = allow_origin.clone();
        tokio_rt.block_on(async {
            state
                .runtime()
                .login_account_async(user_id, allow_origin)
                .await
        })
    };

    if resp.status_code == 200 {
        if kind == LoginPathKind::PasswordReuse {
            logger::info(&format!("SSOLOGIN/{user_id}: 复用现有会话（未重复登录）"));
            return resp;
        }

        let token = resp.header("X-Auth-Token").unwrap_or("").to_string();
        let auth_user_info = state.runtime().auth.user_info().cloned();

        // 写回共享配置（token / user_info），再通知回调
        let cfg_arc = (state.callbacks.get_config)();
        let updated_account: Option<Account> = {
            let mut cfg = cfg_arc.lock().unwrap_or_else(|e| e.into_inner());
            let found = cfg.accounts.iter_mut().find(|a| {
                a.id == rt_account_id || a.id == user_id || a.username == user_id
            });
            match found {
                Some(acc) => {
                    if !token.is_empty() {
                        acc.token = token.clone();
                    }
                    if let Some(info) = auth_user_info.clone() {
                        acc.user_info = Some(info);
                    }
                    Some(acc.clone())
                }
                None => None,
            }
        };

        match updated_account {
            Some(mut acc) => {
                let callbacks = &state.callbacks;
                if kind == LoginPathKind::Qr {
                    (callbacks.on_qr_token_validated)(&mut acc, &token);
                    logger::info(&format!(
                        "SSOLOGIN/{user_id}: Token 换发成功，已更新持久化 Token"
                    ));
                }
                (callbacks.on_login_success)(&mut acc);
            }
            None => {
                logger::warn(&format!(
                    "SSOLOGIN/{user_id}: 登录成功但配置中已找不到该账号，跳过回调"
                ));
            }
        }

        // 登录成功：立即保存配置（不限流，C# onLoginSuccess -> SaveConfig）
        (state.callbacks.save_config)();
        state.last_save_at = Some(Instant::now());

        let nick = auth_user_info
            .as_ref()
            .map(|info| info.nick_name.as_str())
            .unwrap_or("");
        logger::info(&format!("SSOLOGIN/{user_id}: 登录成功 - {nick}"));
        return resp;
    }

    // 失败/拒绝：按 C# 文案记日志（具体判定已在 sso.rs 运行时内完成）
    if resp.status_code == 401 {
        let message = resp
            .body
            .as_ref()
            .and_then(|v| v.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let detail = resp
            .body
            .as_ref()
            .and_then(|v| v.get("detail"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if kind == LoginPathKind::PasswordReuse {
            logger::info(&format!("SSOLOGIN/{user_id}: 复用现有会话（未重复登录）"));
        }
        if message == "login_failed" {
            logger::warn(&format!("SSOLOGIN/{user_id}: 登录失败 - {detail}"));
        } else if message == "qr_token_invalid" {
            logger::warn(&format!(
                "SSOLOGIN/{user_id}: Token 换发失败，需要重新扫码; reason={detail}"
            ));
        } else if message == "qr_credential_missing" {
            logger::warn(&format!(
                "SSOLOGIN/{user_id}: 无可用扫码凭据且当前会话不属该账号，要求重新扫码"
            ));
        } else {
            logger::warn(&format!(
                "SSOLOGIN/{user_id}: 登录未成功（{message}）{detail}"
            ));
        }
    }

    resp
}

fn log_reject(meta: &SsoRequestMeta, peer: SocketAddr, resp: &SsoHttpResponse) {
    let message = resp
        .body
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let path = extract_path(&meta.target);

    if message == ERR_TOO_MANY_REQUESTS {
        logger::warn(&format!(
            "SSO 网关限流：{} 超过每分钟 {SSO_RATE_LIMIT_PER_MINUTE} 次，返回 429",
            meta.remote_key
        ));
    } else if message == ERR_FORBIDDEN_REMOTE {
        logger::warn(&format!(
            "拒绝非本机来源的 SSO 请求: {peer} {} {path}",
            meta.method
        ));
    } else if message == ERR_NOT_FOUND {
        let host = meta.host.as_deref().unwrap_or("");
        if is_allowed_host(host) {
            // Host 合法但路由未知（evaluate_request 把 NotFound 路由也归入 Reject）
            logger::info(&format!("SSO 网关未知路由: {} {path}", meta.method));
        } else {
            logger::warn(&format!(
                "拒绝未知 Host 的 SSO 请求: {host} {} {path}",
                meta.method
            ));
        }
    } else if message == ERR_FORBIDDEN_ORIGIN {
        match meta
            .origin
            .as_deref()
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
        {
            Some(origin) => logger::warn(&format!(
                "拒绝外部 Origin 的 SSO 请求: {origin} {} {path}",
                meta.method
            )),
            None => logger::warn(&format!(
                "拒绝疑似跨站的 SSO 请求: {} {path}",
                meta.method
            )),
        }
    } else {
        logger::warn(&format!(
            "SSO 网关拒绝请求: status={} message={message} {} {path}",
            resp.status_code, meta.method
        ));
    }
}

// ===========================================================================
// 单测（纯逻辑；不运行）
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SeewoUserInfo;

    fn local_peer() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000)
    }

    fn request(
        method: &str,
        target: &str,
        host: Option<&str>,
        extra: &[(&str, &str)],
    ) -> ParsedHttpRequest {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(h) = host {
            headers.push(("host".to_string(), h.to_string()));
        }
        for (k, v) in extra {
            headers.push((k.to_ascii_lowercase(), v.to_string()));
        }
        ParsedHttpRequest {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            body: Vec::new(),
        }
    }

    fn test_state(accounts: Vec<Account>) -> ServerState {
        let shared = Arc::new(Mutex::new(accounts));
        let cfg = Arc::new(Mutex::new(Config::default()));
        let cfg_getter = cfg.clone();
        let accounts_for_config = shared.clone();
        let accounts_for_list = shared.clone();
        let saved = Arc::new(Mutex::new(0usize));

        let callbacks = SsoServerCallbacks {
            get_config: Arc::new(move || {
                {
                    let mut guard = cfg_getter.lock().unwrap();
                    guard.accounts = accounts_for_config.lock().unwrap().clone();
                }
                cfg_getter.clone()
            }),
            get_visible_accounts: Arc::new(move || accounts_for_list.lock().unwrap().clone()),
            on_login_success: Arc::new(|_acc: &mut Account| {}),
            on_qr_token_validated: Arc::new(|_acc: &mut Account, _token: &str| {}),
            save_config: Arc::new(move || {
                *saved.lock().unwrap() += 1;
            }),
            confirm_stop_easi_agent: Box::new(|_pid, _path| false),
        };
        ServerState::new(callbacks)
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("创建测试用 tokio 运行时失败")
    }

    fn full_request(accounts: Vec<Account>, req: &ParsedHttpRequest, peer: SocketAddr) -> SsoHttpResponse {
        let mut state = test_state(accounts);
        let rt = test_runtime();
        handle_parsed_request(&mut state, &rt, peer, req)
    }

    // ---- HTTP 解析 ----

    #[test]
    fn request_line_and_headers_parsing() {
        let head = "GET /getData/SSOLOGIN HTTP/1.1\r\nHost: localhost:24300\r\nOrigin: http://localhost:24300\r\nX-Custom:   a b  ";
        let parsed = parse_request_head(head).expect("应解析成功");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.target, "/getData/SSOLOGIN");
        assert_eq!(
            header_value(&parsed.headers, "host"),
            Some("localhost:24300")
        );
        assert_eq!(
            header_value(&parsed.headers, "HOST"),
            Some("localhost:24300")
        );
        assert_eq!(header_value(&parsed.headers, "x-custom"), Some("a b"));
        assert_eq!(header_value(&parsed.headers, "missing"), None);
    }

    #[test]
    fn malformed_request_line_is_rejected() {
        assert!(parse_request_head("").is_err());
        assert!(parse_request_head("GET").is_err());
        assert!(parse_request_head("GET /path").is_err());
        assert!(parse_request_head("GET /path HTTP/1.1\r\nBadHeaderLine").is_err());
        assert!(parse_request_head("GET /path HTTP/1.1\r\n: value").is_err());
        let ok = parse_request_head("post /saveData HTTP/1.1").expect("无头也能解析");
        assert_eq!(ok.method, "post");
        assert_eq!(ok.target, "/saveData");
        assert!(ok.headers.is_empty());
    }

    #[test]
    fn head_terminator_detection() {
        assert_eq!(find_head_terminator(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Some((23, 4)));
        assert_eq!(find_head_terminator(b"GET / HTTP/1.1\nHost: a\n\nBODY"), Some((22, 2)));
        assert_eq!(find_head_terminator(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(find_head_terminator(b""), None);
    }

    #[test]
    fn truncate_chars_works() {
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("abcdef", 10), "abcdef");
        assert_eq!(truncate_chars("中文测试", 2), "中文");
    }

    // ---- 响应序列化 ----

    #[test]
    fn serialize_ok_json_response() {
        let resp = http_ok(Some("http://localhost:24300".to_string()));
        let text = String::from_utf8(serialize_http_response(&resp)).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(text.contains("Access-Control-Allow-Origin: http://localhost:24300\r\n"));
        assert!(text.contains("Vary: Origin\r\n"));
        let body = r#"{"message":"success","statusCode":"200"}"#;
        assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(text.contains("Connection: close\r\n\r\n"));
        assert!(text.ends_with(body));
    }

    #[test]
    fn serialize_login_success_has_cookie_and_token() {
        let resp = crate::sso::http_login_success("tok-123", None);
        let text = String::from_utf8(serialize_http_response(&resp)).unwrap();
        assert!(text.contains("Set-Cookie: pt_token=tok-123; Path=/; HttpOnly; SameSite=Lax\r\n"));
        assert!(text.contains("X-Auth-Token: tok-123\r\n"));
        assert!(!text.contains("Access-Control-Allow-Origin"));
    }

    #[test]
    fn serialize_preflight_has_no_content_type_and_zero_length() {
        let resp = preflight_response(None);
        let text = String::from_utf8(serialize_http_response(&resp)).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!text.contains("\r\nContent-Type:"));
        assert!(text.contains("Content-Length: 0\r\n"));
        assert!(text.contains("Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"));
        assert!(text.contains("Access-Control-Allow-Headers: Content-Type, Authorization\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn cors_common_headers_are_added_once() {
        let resp = with_cors_common_headers(http_ok(None));
        assert_eq!(
            resp.header("Access-Control-Allow-Methods"),
            Some(SSO_ALLOWED_METHODS)
        );
        assert_eq!(
            resp.header("Access-Control-Allow-Headers"),
            Some(SSO_ALLOWED_HEADERS)
        );
        let count = resp
            .extra_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Access-Control-Allow-Methods"))
            .count();
        assert_eq!(count, 1);

        // 预检响应已自带，不重复
        let pre = with_cors_common_headers(preflight_response(None));
        let count = pre
            .extra_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Access-Control-Allow-Methods"))
            .count();
        assert_eq!(count, 1);
    }

    // ---- 请求准入（走 sso.rs 的 evaluate_request） ----

    #[test]
    fn non_loopback_peer_is_forbidden() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/getData/SSOLOGIN", Some("localhost:24300"), &[]),
            SocketAddr::from(([192, 168, 1, 10], 5000)),
        );
        assert_eq!(resp.status_code, 403);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("forbidden_remote")
        );
        assert!(resp.extra_headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Access-Control-Allow-Methods")));
    }

    #[test]
    fn unknown_host_is_not_found() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/getData/SSOLOGIN", Some("evil.example:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 404);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("not_found")
        );
    }

    #[test]
    fn external_origin_is_forbidden() {
        let resp = full_request(
            Vec::new(),
            &request(
                "GET",
                "/getData/SSOLOGIN",
                Some("localhost:24300"),
                &[("Origin", "https://evil.example")],
            ),
            local_peer(),
        );
        assert_eq!(resp.status_code, 403);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("forbidden_origin")
        );
    }

    #[test]
    fn options_preflight_returns_200_with_cors_headers() {
        let resp = full_request(
            Vec::new(),
            &request(
                "OPTIONS",
                "/getData/SSOLOGIN",
                Some("localhost:24300"),
                &[("Origin", "http://localhost:24300")],
            ),
            local_peer(),
        );
        assert_eq!(resp.status_code, 200);
        assert!(resp.body.is_none());
        assert_eq!(
            resp.header("Access-Control-Allow-Origin"),
            Some("http://localhost:24300")
        );
        assert_eq!(
            resp.header("Access-Control-Allow-Methods"),
            Some(SSO_ALLOWED_METHODS)
        );
        assert!(resp.header("Content-Type").is_none());
    }

    // ---- 业务路由（不触网：空账号 / 无凭据扫码账号） ----

    #[test]
    fn list_accounts_empty_returns_success() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/getData/SSOLOGIN", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 200);
        let body = resp.body.as_ref().unwrap();
        assert_eq!(body["message"].as_str(), Some("success"));
        assert_eq!(body["statusCode"].as_str(), Some("200"));
        assert_eq!(body["data"].as_array().map(|a| a.len()), Some(0));
        // 路由响应带 C# 无条件附加的 CORS 头
        assert_eq!(
            resp.header("Access-Control-Allow-Methods"),
            Some(SSO_ALLOWED_METHODS)
        );
    }

    #[test]
    fn list_accounts_maps_pt_fields() {
        let account = Account {
            id: "acc-1".to_string(),
            name: "昵称A".to_string(),
            username: "13800000000".to_string(),
            password: "pw".to_string(),
            ..Default::default()
        };
        let resp = full_request(
            vec![account],
            &request("GET", "/getData/SSOLOGIN", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 200);
        let body = resp.body.as_ref().unwrap();
        let data = body["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["pt_appid"].as_str(), Some("acc-1"));
        assert_eq!(data[0]["pt_userid"].as_str(), Some("acc-1"));
        assert_eq!(data[0]["pt_username"].as_str(), Some("昵称A"));
        assert_eq!(data[0]["pt_photourl"].as_str(), Some(""));
    }

    #[test]
    fn login_unknown_user_is_404() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/getData/SSOLOGIN/acc-1", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 404);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("user_not_found")
        );
    }

    #[test]
    fn login_qr_account_without_credential_is_401() {
        // password 为空 → 扫码账号；无 token、会话不匹配 → qr_credential_missing（不触网）
        let account = Account {
            id: "acc-qr".to_string(),
            name: "".to_string(),
            username: "13800000001".to_string(),
            password: "".to_string(),
            token: "".to_string(),
            ..Default::default()
        };
        let resp = full_request(
            vec![account.clone()],
            &request("GET", "/getData/SSOLOGIN/acc-qr", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 401);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("qr_credential_missing")
        );
        // 也能按 username 命中
        let resp = full_request(
            vec![account],
            &request(
                "GET",
                "/getData/SSOLOGIN/13800000001",
                Some("localhost:24300"),
                &[],
            ),
            local_peer(),
        );
        assert_eq!(resp.status_code, 401);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("qr_credential_missing")
        );
    }

    #[test]
    fn logout_and_savedata_return_success() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/getData/SSOLOGOUT", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 200);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("success")
        );

        let resp = full_request(
            Vec::new(),
            &request("POST", "/saveData", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 200);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("success")
        );
    }

    #[test]
    fn unknown_route_is_404_not_found() {
        let resp = full_request(
            Vec::new(),
            &request("GET", "/nope", Some("localhost:24300"), &[]),
            local_peer(),
        );
        assert_eq!(resp.status_code, 404);
        assert_eq!(
            resp.body.as_ref().unwrap()["message"].as_str(),
            Some("not_found")
        );
    }

    // ---- EasiAgent 路径判定 ----

    #[test]
    fn trusted_easi_agent_path_matching() {
        assert!(is_trusted_easi_agent_path(
            r"C:\Program Files\Seewo\EasiAgent\EasiAgent.exe"
        ));
        assert!(is_trusted_easi_agent_path(
            r"c:\seewo\easiagent\easiagent.exe"
        ));
        assert!(is_trusted_easi_agent_path(
            r"C:\Users\u\AppData\Local\Seewo\EasiAgent\EasiAgent.exe"
        ));
        assert!(is_trusted_easi_agent_path(
            "D:/Seewo/EasiAgent/EasiAgent.exe"
        ));
        assert!(is_trusted_easi_agent_path(
            "  C:\\Program Files\\Seewo\\EasiAgent\\EasiAgent.exe  "
        ));

        assert!(!is_trusted_easi_agent_path(""));
        assert!(!is_trusted_easi_agent_path(r"C:\Program Files\Seewo\EasiAgent\EasiAgent.exe.bak"));
        assert!(!is_trusted_easi_agent_path(r"C:\Program Files\Seewo\EasiAgent\Other.exe"));
        assert!(!is_trusted_easi_agent_path(r"C:\Program Files\Seewo\EasiAgent\EasiAgent.exe\sub.exe"));
        assert!(!is_trusted_easi_agent_path(r"EasiAgent.exe"));
        assert!(!is_trusted_easi_agent_path(r"C:\Program Files\Seewo\EasiNote\EasiAgent.exe"));
    }

    // ---- 账号运行时字段合并 ----

    #[test]
    fn config_account_conversion_keeps_qr_token_only_for_qr_accounts() {
        let qr = Account {
            id: "acc-qr".to_string(),
            username: "qr-user".to_string(),
            password: "".to_string(),
            token: "qr-token".to_string(),
            ..Default::default()
        };
        let qr_rt = seewo_account_from_config(&qr);
        assert_eq!(qr_rt.qr_session_token.as_deref(), Some("qr-token"));
        assert_eq!(qr_rt.password, "");

        let pw = Account {
            id: "acc-pw".to_string(),
            username: "pw-user".to_string(),
            password: "secret".to_string(),
            token: "pt-token".to_string(),
            ..Default::default()
        };
        let pw_rt = seewo_account_from_config(&pw);
        assert_eq!(pw_rt.qr_session_token, None);
        assert_eq!(pw_rt.password, "secret");
    }

    #[test]
    fn sync_accounts_preserves_runtime_fields_and_picks_up_config_changes() {
        let account = Account {
            id: "acc-1".to_string(),
            name: "旧名".to_string(),
            username: "user-1".to_string(),
            password: "pw".to_string(),
            ..Default::default()
        };
        let mut state = test_state(vec![account]);
        {
            let rt = state.runtime();
            rt.accounts[0].qr_session_token = Some("runtime-token".to_string());
            rt.accounts[0].request_count = 7;
            rt.accounts[0].user_info = Some(SeewoUserInfo::default());
        }
        state.sync_accounts();
        let rt = state.runtime();
        assert_eq!(rt.accounts.len(), 1);
        assert_eq!(rt.accounts[0].qr_session_token.as_deref(), Some("runtime-token"));
        assert_eq!(rt.accounts[0].request_count, 7);
        assert!(rt.accounts[0].user_info.is_some());
    }

    #[test]
    fn login_path_kind_classification() {
        assert_eq!(LoginPathKind::classify(true, false), LoginPathKind::Qr);
        assert_eq!(LoginPathKind::classify(true, true), LoginPathKind::Qr);
        assert_eq!(
            LoginPathKind::classify(false, true),
            LoginPathKind::PasswordReuse
        );
        assert_eq!(
            LoginPathKind::classify(false, false),
            LoginPathKind::PasswordLogin
        );
    }
}
