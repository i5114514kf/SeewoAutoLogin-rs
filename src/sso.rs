//! 希沃 SSO 本地网关，移植自 C# 版 `Services/SeewoSsoGateway.cs`。
//!
//! 本模块负责与 HTTP 传输无关的部分：
//! - 监听地址约定：`127.0.0.1:24300`（被占用时回退 `24301..=24309`）；`local.id.seewo.com`
//!   映射到 `127.0.0.1` 由 hosts 修改完成（C# `HostsFileService`，**未移植**，需管理员权限）。
//! - 请求准入：每 remote key 每分钟 120 次限流（429）、仅回环地址（403 forbidden_remote）、
//!   Host 白名单（否则 404 not_found）、CORS（本机 Origin 回显；外部 Origin 或
//!   `Sec-Fetch-Site: cross-site` 且无 Origin 时 403 forbidden_origin）。
//! - 路由（大小写不敏感）：
//!   - `GET  /getData/SSOLOGIN`            -> 手机端“设备上登录”的账号列表（最多 6 个）
//!   - `GET  /getData/SSOLOGIN/{userId}`   -> 选中账号登录；成功返回 `pt_token` JSON，并带
//!     `Set-Cookie: pt_token=...; Path=/; HttpOnly; SameSite=Lax` 与 `X-Auth-Token` 头
//!   - `GET  /getData/SSOLOGOUT`           -> 清空会话，返回 `{message:"success",statusCode:"200"}`
//!   - `POST /saveData`（或 /saveData/）    -> 同样返回 success（C# 仅此行为）
//!   - `OPTIONS *`                         -> 200 空响应 + CORS 允许方法/头
//! - 业务编排：`SsoGatewayRuntime` 负责账号列表轮换、密码/扫码账号登录、失败冷却。
//!
//! 未移植（接入层需要自己完成，或后续补齐）：
//! - 本地 HTTP 监听器本身（接受连接、解析请求行/头、写响应）。可用 `tiny_http`、`hyper`、
//!   或 `tokio::net::TcpListener` 手写；把解析结果填进 `SsoRequestMeta`，调用
//!   `evaluate_request` + `handle_decision_async`，最后把 `SsoHttpResponse` 写回：
//!   先写状态行，再写 `extra_headers`（已含 Content-Type / Access-Control-Allow-Origin /
//!   Vary: Origin / Set-Cookie / X-Auth-Token），最后写 JSON body（`body=None` 则无 body）。
//! - Hosts 文件写入与提权、自签证书（本网关是纯 HTTP）。
//! - 扫码会话持久化（`QrSessionStore`）与账号密码解密：`SeewoAccount.qr_session_token`
//!   目前是占位字段，`password` 为明文占位。
//! - C# 网关中与“配置窗口/托盘”交互的回调（例如登录成功后刷新账号状态）只留了 TODO。

use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::auth::{
    SeewoAccount, SeewoAuthService, SeewoUserInfo, SeewoUserListRotation, LOGIN_FAILURE_COOLDOWN,
};

pub const SSO_EXPECTED_PORT: u16 = 24300;
pub const SSO_FALLBACK_PORT_START: u16 = 24301;
pub const SSO_FALLBACK_PORT_END: u16 = 24309;
pub const SSO_RATE_LIMIT_PER_MINUTE: usize = 120;
pub const SSO_RATE_WINDOW_SECS: u64 = 60;
pub const MAX_VISIBLE_ACCOUNTS: usize = 6;

/// Host 头允许值（去掉端口、不区分大小写；`::1` 在 Host 头里通常带方括号）。
pub const SSO_ALLOWED_HOSTS: [&str; 5] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "[::1]",
    "local.id.seewo.com",
];

pub const SSO_ALLOWED_METHODS: &str = "GET, POST, DELETE, OPTIONS";
pub const SSO_ALLOWED_HEADERS: &str = "Content-Type, Authorization";

// C# 网关响应里的 `message` 错误码常量。
pub const ERR_TOO_MANY_REQUESTS: &str = "too_many_requests";
pub const ERR_FORBIDDEN_REMOTE: &str = "forbidden_remote";
pub const ERR_FORBIDDEN_ORIGIN: &str = "forbidden_origin";
pub const ERR_NOT_FOUND: &str = "not_found";
pub const ERR_LOGIN_FAILED: &str = "login_failed";
pub const ERR_QR_TOKEN_INVALID: &str = "qr_token_invalid";
pub const ERR_QR_CREDENTIAL_MISSING: &str = "qr_credential_missing";
pub const ERR_USER_NOT_FOUND: &str = "user_not_found";

// ===========================================================================
// Host / Origin / CORS
// ===========================================================================

/// 去掉 Host 头里的端口：`localhost:24300` -> `localhost`，`[::1]:24300` -> `[::1]`。
pub fn host_without_port(host_header: &str) -> &str {
    let h = host_header.trim();
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &h[..end + 2];
        }
    }
    match h.rfind(':') {
        Some(i) if !h[..i].contains(':') => &h[..i],
        _ => h,
    }
}

pub fn is_allowed_host(host_header: &str) -> bool {
    let host = host_without_port(host_header);
    SSO_ALLOWED_HOSTS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

pub fn origin_is_local(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    is_allowed_host(authority)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsDecision {
    /// 本机 Origin，回显 `Access-Control-Allow-Origin: {origin}`。
    Allow { origin: String },
    /// 外部 Origin（或 Origin 缺失但 `Sec-Fetch-Site: cross-site`）-> 403。
    ForbiddenOrigin,
    /// 没有 CORS 相关头，正常处理（非浏览器请求）。
    NoCors,
}

pub fn cors_decision(
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> CorsDecision {
    if let Some(origin) = origin.map(str::trim).filter(|o| !o.is_empty()) {
        if origin_is_local(origin) {
            return CorsDecision::Allow {
                origin: origin.to_string(),
            };
        }
        return CorsDecision::ForbiddenOrigin;
    }
    if sec_fetch_site
        .map(|s| s.trim().eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false)
    {
        return CorsDecision::ForbiddenOrigin;
    }
    CorsDecision::NoCors
}

// ===========================================================================
// 路由
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsoRoute {
    Preflight,
    ListAccounts,
    AccountLogin(String),
    Logout,
    SaveData,
    NotFound,
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn is_path_or_slash(path: &str, expected: &str) -> bool {
    match strip_prefix_ci(path, expected) {
        Some(rest) => rest.is_empty() || rest == "/",
        None => false,
    }
}

/// 从 request-target 取路径：去掉 query/fragment；支持 absolute-form（`http://host/path`）。
pub fn extract_path(target: &str) -> &str {
    let mut t = target.trim();
    if let Some(rest) = strip_prefix_ci(t, "http://").or_else(|| strip_prefix_ci(t, "https://")) {
        t = match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        };
    }
    t.split(['?', '#']).next().unwrap_or("")
}

pub fn resolve_route(method: &str, target: &str) -> SsoRoute {
    let method = method.trim();
    if method.eq_ignore_ascii_case("OPTIONS") {
        return SsoRoute::Preflight;
    }

    let path = extract_path(target);
    if method.eq_ignore_ascii_case("GET") {
        if let Some(rest) = strip_prefix_ci(path, "/getData/SSOLOGIN/") {
            if rest.is_empty() || rest == "/" {
                return SsoRoute::ListAccounts;
            }
            let id = rest.split('/').next().unwrap_or(rest);
            if id.is_empty() {
                return SsoRoute::NotFound;
            }
            return SsoRoute::AccountLogin(percent_decode(id));
        }
        if is_path_or_slash(path, "/getData/SSOLOGIN") {
            return SsoRoute::ListAccounts;
        }
        if is_path_or_slash(path, "/getData/SSOLOGOUT") {
            return SsoRoute::Logout;
        }
        return SsoRoute::NotFound;
    }

    if method.eq_ignore_ascii_case("POST") && is_path_or_slash(path, "/saveData") {
        return SsoRoute::SaveData;
    }

    SsoRoute::NotFound
}

pub fn percent_decode(input: &str) -> String {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ===========================================================================
// 限流
// ===========================================================================

/// 每个 remote key 60 秒滑动窗口内最多 120 次请求。
#[derive(Debug, Default)]
pub struct SsoRateLimiter {
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl SsoRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&self, key: &str) -> bool {
        self.check_at(key, Instant::now())
    }

    /// 可注入时间戳的版本（便于单测）。`true` = 允许并已记录。
    pub fn check_at(&self, key: &str, now: Instant) -> bool {
        let window = std::time::Duration::from_secs(SSO_RATE_WINDOW_SECS);
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let queue = hits.entry(key.to_string()).or_default();
        while let Some(front) = queue.front().copied() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= SSO_RATE_LIMIT_PER_MINUTE {
            return false;
        }
        queue.push_back(now);
        true
    }
}

// ===========================================================================
// 请求准入 + 响应构造
// ===========================================================================

/// 传输层解析后的请求元数据。`remote_key` 建议用 remote IP 字符串；
/// `remote_is_loopback` 由 `std::net::IpAddr::is_loopback()` 得出。
#[derive(Debug, Clone)]
pub struct SsoRequestMeta {
    pub method: String,
    pub target: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub remote_key: String,
    pub remote_is_loopback: bool,
}

/// 与传输无关的 HTTP 响应描述。传输层负责写出状态码、`extra_headers`、`body`。
#[derive(Debug, Clone, PartialEq)]
pub struct SsoHttpResponse {
    pub status_code: u16,
    /// JSON 响应体；`None` 表示空响应（OPTIONS 预检等）。
    pub body: Option<Value>,
    /// 本机 Origin 时回显的 `Access-Control-Allow-Origin` 值。
    pub allow_origin: Option<String>,
    pub extra_headers: Vec<(String, String)>,
}

impl SsoHttpResponse {
    fn base_headers(allow_origin: &Option<String>) -> Vec<(String, String)> {
        let mut headers = vec![(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        )];
        if let Some(origin) = allow_origin {
            headers.push((
                "Access-Control-Allow-Origin".to_string(),
                origin.clone(),
            ));
            headers.push(("Vary".to_string(), "Origin".to_string()));
        }
        headers
    }

    pub fn json(status_code: u16, body: Value, allow_origin: Option<String>) -> Self {
        let extra_headers = Self::base_headers(&allow_origin);
        Self {
            status_code,
            body: Some(body),
            allow_origin,
            extra_headers,
        }
    }

    pub fn empty(status_code: u16, allow_origin: Option<String>) -> Self {
        let extra_headers = Self::base_headers(&allow_origin);
        Self {
            status_code,
            body: None,
            allow_origin,
            extra_headers,
        }
    }

    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.extra_headers
            .push((name.to_string(), value.into()));
        self
    }

    /// 大小写不敏感地取响应头。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.extra_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SsoDecision {
    /// 预检：回 `preflight_response(allow_origin)`。
    Preflight { allow_origin: Option<String> },
    /// 交给业务：按 `route` 调 `SsoGatewayRuntime`（见 `handle_decision_async`）。
    Route {
        route: SsoRoute,
        allow_origin: Option<String>,
    },
    /// 网关直接拒绝，原样返回。
    Reject(SsoHttpResponse),
}

/// 网关准入判定。顺序与 C# 一致：限流 -> 仅回环 -> Host 白名单 -> CORS -> 路由。
pub fn evaluate_request(meta: &SsoRequestMeta, limiter: &SsoRateLimiter) -> SsoDecision {
    if !limiter.check_and_record(&meta.remote_key) {
        return SsoDecision::Reject(SsoHttpResponse::json(
            429,
            error_body(ERR_TOO_MANY_REQUESTS, 429, None),
            None,
        ));
    }

    if !meta.remote_is_loopback {
        return SsoDecision::Reject(SsoHttpResponse::json(
            403,
            error_body(ERR_FORBIDDEN_REMOTE, 403, None),
            None,
        ));
    }

    let host_ok = meta.host.as_deref().map(is_allowed_host).unwrap_or(false);
    if !host_ok {
        return SsoDecision::Reject(SsoHttpResponse::json(
            404,
            error_body(ERR_NOT_FOUND, 404, None),
            None,
        ));
    }

    let allow_origin = match cors_decision(meta.origin.as_deref(), meta.sec_fetch_site.as_deref()) {
        CorsDecision::Allow { origin } => Some(origin),
        CorsDecision::ForbiddenOrigin => {
            return SsoDecision::Reject(SsoHttpResponse::json(
                403,
                error_body(ERR_FORBIDDEN_ORIGIN, 403, None),
                None,
            ))
        }
        CorsDecision::NoCors => None,
    };

    match resolve_route(&meta.method, &meta.target) {
        SsoRoute::Preflight => SsoDecision::Preflight { allow_origin },
        SsoRoute::NotFound => SsoDecision::Reject(SsoHttpResponse::json(
            404,
            error_body(ERR_NOT_FOUND, 404, None),
            allow_origin,
        )),
        route => SsoDecision::Route {
            route,
            allow_origin,
        },
    }
}

/// OPTIONS 预检响应：200 空 body + CORS 允许方法/头 + Vary: Origin（有本机 Origin 时）。
pub fn preflight_response(allow_origin: Option<String>) -> SsoHttpResponse {
    let mut resp = SsoHttpResponse::empty(200, allow_origin);
    resp.extra_headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("Content-Type"));
    resp.with_header("Access-Control-Allow-Methods", SSO_ALLOWED_METHODS)
        .with_header("Access-Control-Allow-Headers", SSO_ALLOWED_HEADERS)
}

pub fn success_body() -> Value {
    json!({"message": "success", "statusCode": "200"})
}

pub fn error_body(message: &str, status: u16, detail: Option<&str>) -> Value {
    let mut body = json!({"message": message, "statusCode": status.to_string()});
    if let Some(detail) = detail.filter(|d| !d.is_empty()) {
        body["detail"] = Value::String(detail.to_string());
    }
    body
}

pub fn list_accounts_body(accounts: &[SsoAccountView]) -> Value {
    json!({
        "message": "success",
        "statusCode": "200",
        "data": accounts.iter().map(SsoAccountView::to_json).collect::<Vec<_>>(),
    })
}

pub fn login_success_body(token: &str) -> Value {
    json!({
        "message": "success",
        "statusCode": "200",
        "data": { "pt_token": token },
    })
}

pub fn cookie_header_for_token(token: &str) -> String {
    format!("pt_token={token}; Path=/; HttpOnly; SameSite=Lax")
}

/// 只带 success 的 200 响应（logout / saveData）。
pub fn http_ok(allow_origin: Option<String>) -> SsoHttpResponse {
    SsoHttpResponse::json(200, success_body(), allow_origin)
}

pub fn http_list_accounts(
    accounts: &[SsoAccountView],
    allow_origin: Option<String>,
) -> SsoHttpResponse {
    SsoHttpResponse::json(200, list_accounts_body(accounts), allow_origin)
}

pub fn http_login_success(token: &str, allow_origin: Option<String>) -> SsoHttpResponse {
    SsoHttpResponse::json(200, login_success_body(token), allow_origin)
        .with_header("Set-Cookie", cookie_header_for_token(token))
        .with_header("X-Auth-Token", token)
}

pub fn http_error(
    status: u16,
    message: &str,
    detail: Option<&str>,
    allow_origin: Option<String>,
) -> SsoHttpResponse {
    SsoHttpResponse::json(status, error_body(message, status, detail), allow_origin)
}

pub fn http_not_found(allow_origin: Option<String>) -> SsoHttpResponse {
    http_error(404, ERR_NOT_FOUND, None, allow_origin)
}

// ===========================================================================
// 账号列表视图（pt_* 字段）
// ===========================================================================

/// `/getData/SSOLOGIN` 里每个账号的 `data[]` 元素。字段照 C# 的 `pt_*` 命名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoAccountView {
    /// `pt_appid` 与 `pt_userid`（同为账号 id）。
    pub id: String,
    /// `pt_nickname`：DisplayName ?? UserInfo.NickName ?? Username。
    pub nickname: String,
    /// `pt_username`：UserInfo.RealName ?? DisplayName ?? Username（注意不是登录用户名）。
    pub username: String,
    /// `pt_photourl`：UserInfo.PhotoUrl ?? ""。
    pub photo_url: String,
}

fn first_non_empty<'a>(values: &[&'a str]) -> &'a str {
    values
        .iter()
        .copied()
        .find(|v| !v.is_empty())
        .unwrap_or("")
}

impl SsoAccountView {
    pub fn from_account(account: &SeewoAccount) -> Self {
        let user: Option<&SeewoUserInfo> = account.user_info.as_ref();
        let nick = user.map(|u| u.nick_name.as_str()).unwrap_or("");
        let real = user.map(|u| u.real_name.as_str()).unwrap_or("");
        let photo = user.map(|u| u.photo_url.as_str()).unwrap_or("");

        let nickname = first_non_empty(&[&account.display_name, nick, &account.username]);
        let username = first_non_empty(&[real, &account.display_name, &account.username]);
        let photo_url = photo.to_string();

        Self {
            id: account.id.clone(),
            nickname: nickname.to_string(),
            username: username.to_string(),
            photo_url,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "pt_nickname": self.nickname,
            "pt_appid": self.id,
            "pt_userid": self.id,
            "pt_username": self.username,
            "pt_photourl": self.photo_url,
        })
    }
}

// ===========================================================================
// 业务编排（对应 C# SeewoSsoGateway 的账号流程）
// ===========================================================================

fn cooldown() -> chrono::Duration {
    chrono::Duration::from_std(LOGIN_FAILURE_COOLDOWN)
        .unwrap_or_else(|_| chrono::Duration::seconds(60))
}

/// SSO 网关运行态：账号列表 + 认证服务 + 轮换/失败冷却。
///
/// 并发说明：本结构所有方法都是 `&mut self`，天然串行（C# 侧用 `_loginGate` 信号量串行登录）；
/// 传输层应把整个 `SsoGatewayRuntime` 放进单个任务/互斥锁里，逐个处理请求。
pub struct SsoGatewayRuntime {
    pub accounts: Vec<SeewoAccount>,
    pub rotation_enabled: bool,
    pub rotation_group_size: i64,
    pub auth: SeewoAuthService,
    rotation: SeewoUserListRotation,
    /// 账号 id -> (上次登录失败消息, 失败时间)。
    last_login_errors: HashMap<String, (String, DateTime<Utc>)>,
}

impl SsoGatewayRuntime {
    pub fn new(
        accounts: Vec<SeewoAccount>,
        rotation_enabled: bool,
        rotation_group_size: i64,
    ) -> Self {
        Self {
            accounts,
            rotation_enabled,
            rotation_group_size,
            auth: SeewoAuthService::new(),
            rotation: SeewoUserListRotation::new(),
            last_login_errors: HashMap::new(),
        }
    }

    /// 供 Hosts/日志使用的轮换组号。
    pub fn rotation_group_index(&self) -> usize {
        self.rotation.current_group_index()
    }

    /// 当前应展示给手机端的账号（最多 6 个）。
    /// - 过滤 username 为空的账号；
    /// - 轮换开启且账号数 > 6 时按组轮换；否则按顺序取前 6 个；
    /// - 被展示的账号 `request_count += 1`、`last_request_at_utc = now`。
    pub fn visible_accounts(&mut self) -> Vec<SsoAccountView> {
        let eligible: Vec<SeewoAccount> = self
            .accounts
            .iter()
            .filter(|a| !a.username.trim().is_empty())
            .cloned()
            .collect();

        let selected: Vec<SeewoAccount> =
            if self.rotation_enabled && eligible.len() > MAX_VISIBLE_ACCOUNTS {
                self.rotation
                    .select_accounts_for_request(&eligible, self.rotation_group_size)
                    .accounts
            } else {
                eligible
            };
        let selected: Vec<SeewoAccount> = selected
            .into_iter()
            .take(MAX_VISIBLE_ACCOUNTS)
            .collect();

        let now = Utc::now();
        for account in self.accounts.iter_mut() {
            if selected.iter().any(|served| served.id == account.id) {
                account.request_count = account.request_count.saturating_add(1);
                account.last_request_at_utc = Some(now);
            }
        }

        selected
            .iter()
            .map(SsoAccountView::from_account)
            .collect()
    }

    /// `/getData/SSOLOGIN/{userId}`：按账号 id 或 username 匹配账号并登录。
    pub async fn login_account_async(
        &mut self,
        user_id: &str,
        allow_origin: Option<String>,
    ) -> SsoHttpResponse {
        self.login_account_at_async(user_id, Utc::now(), allow_origin)
            .await
    }

    /// 带注入时间的登录流程（便于测试接入方绕过真实等待）。
    pub async fn login_account_at_async(
        &mut self,
        user_id: &str,
        now: DateTime<Utc>,
        allow_origin: Option<String>,
    ) -> SsoHttpResponse {
        let Some(idx) = self
            .accounts
            .iter()
            .position(|a| a.id == user_id || a.username == user_id)
        else {
            return http_error(404, ERR_USER_NOT_FOUND, None, allow_origin);
        };

        let id = self.accounts[idx].id.clone();
        let username = self.accounts[idx].username.clone();
        let password = self.accounts[idx].password.clone();
        let user_info = self.accounts[idx].user_info.clone();
        let qr_token = self.accounts[idx].qr_session_token.clone();

        // ---- 扫码账号（C# 约定：password 为空即扫码账号）----
        if password.is_empty() {
            let mut matches = self.auth.session().is_session_for(user_info.as_ref());
            if !matches {
                if let Some(token) = qr_token.as_deref() {
                    self.auth
                        .restore_qr_session(Some(token), user_info.clone());
                    matches = self.auth.session().is_session_for(user_info.as_ref());
                }
            }

            if matches {
                let result = self.auth.exchange_current_token_async().await;
                if result.success {
                    let token = result.token.clone().unwrap_or_default();
                    if let Some(new_info) = result.user_info.clone() {
                        self.accounts[idx].user_info = Some(new_info);
                    }
                    self.accounts[idx].qr_session_token = Some(token.clone());
                    // TODO(未移植): C# onQrTokenValidated 回调把新 token 写回 QrSessionStore（DPAPI）。
                    return http_login_success(&token, allow_origin);
                }
                let detail = result.error_message.unwrap_or_default();
                return http_error(
                    401,
                    ERR_QR_TOKEN_INVALID,
                    (!detail.is_empty()).then_some(detail.as_str()),
                    allow_origin,
                );
            }

            return http_error(
                401,
                ERR_QR_CREDENTIAL_MISSING,
                Some("该账号没有可用的扫码凭据，需要重新扫码添加"),
                allow_origin,
            );
        }

        // ---- 密码账号 ----
        // 失败冷却 60 秒：期间直接 401 login_failed，detail 为上次错误。
        if let Some((last_error, failed_at)) = self.last_login_errors.get(&id).cloned() {
            if now.signed_duration_since(failed_at) < cooldown() {
                return http_error(
                    401,
                    ERR_LOGIN_FAILED,
                    (!last_error.is_empty()).then_some(last_error.as_str()),
                    allow_origin,
                );
            }
        }

        // 同一 token 已属于该账号：直接复用，避免重复登录。
        if self.auth.session().is_session_for(user_info.as_ref()) {
            let current = self.auth.session().current_login_result();
            if current.success {
                return http_login_success(
                    current.token.as_deref().unwrap_or_default(),
                    allow_origin,
                );
            }
            let detail = current.error_message.unwrap_or_default();
            return http_error(
                401,
                ERR_LOGIN_FAILED,
                (!detail.is_empty()).then_some(detail.as_str()),
                allow_origin,
            );
        }

        let result = self.auth.login_async(&username, &password).await;
        if result.success {
            self.last_login_errors.remove(&id);
            if let Some(new_info) = result.user_info.clone() {
                self.accounts[idx].user_info = Some(new_info);
            }
            let token = result.token.clone().unwrap_or_default();
            // TODO(未移植): C# 登录成功回调（账号状态刷新/配置落盘）。
            http_login_success(&token, allow_origin)
        } else {
            let detail = result.error_message.clone().unwrap_or_default();
            self.last_login_errors.insert(id, (detail.clone(), now));
            http_error(
                401,
                ERR_LOGIN_FAILED,
                (!detail.is_empty()).then_some(detail.as_str()),
                allow_origin,
            )
        }
    }

    /// `/getData/SSOLOGOUT`：清空当前会话并返回 success。
    pub fn logout_http(&mut self, allow_origin: Option<String>) -> SsoHttpResponse {
        self.auth.session_mut().logout();
        http_ok(allow_origin)
    }
}

/// 按 `evaluate_request` 的判定生成最终响应（接入层的最小闭环）：
/// `evaluate_request` -> `handle_decision_async` -> 写出 `SsoHttpResponse`。
pub async fn handle_decision_async(
    runtime: &mut SsoGatewayRuntime,
    decision: SsoDecision,
) -> SsoHttpResponse {
    match decision {
        SsoDecision::Preflight { allow_origin } => preflight_response(allow_origin),
        SsoDecision::Reject(response) => response,
        SsoDecision::Route {
            route,
            allow_origin,
        } => match route {
            SsoRoute::ListAccounts => {
                let views = runtime.visible_accounts();
                http_list_accounts(&views, allow_origin)
            }
            SsoRoute::AccountLogin(user_id) => {
                runtime.login_account_async(&user_id, allow_origin).await
            }
            SsoRoute::Logout => runtime.logout_http(allow_origin),
            SsoRoute::SaveData => http_ok(allow_origin),
            SsoRoute::Preflight | SsoRoute::NotFound => http_not_found(allow_origin),
        },
    }
}

// ===========================================================================
// 测试（纯逻辑，不访问网络）
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SeewoUserInfo;
    use std::time::Duration;

    #[test]
    fn host_parsing_and_whitelist() {
        assert_eq!(host_without_port("localhost:24300"), "localhost");
        assert_eq!(host_without_port("127.0.0.1"), "127.0.0.1");
        assert_eq!(host_without_port("[::1]:24300"), "[::1]");
        assert_eq!(host_without_port("[::1]"), "[::1]");
        assert_eq!(host_without_port("::1"), "::1");

        assert!(is_allowed_host("localhost:24300"));
        assert!(is_allowed_host("LOCALHOST:24300"));
        assert!(is_allowed_host("127.0.0.1:24300"));
        assert!(is_allowed_host("[::1]:24300"));
        assert!(is_allowed_host("local.id.seewo.com:24300"));
        assert!(is_allowed_host("localhost"));
        assert!(!is_allowed_host("evil.com:24300"));
        assert!(!is_allowed_host("127.0.0.1.evil.com"));
        assert!(!is_allowed_host("localhost.evil.com"));
        assert!(!is_allowed_host(""));
    }

    #[test]
    fn origin_and_cors_policy() {
        assert!(origin_is_local("http://localhost:24300"));
        assert!(origin_is_local("https://LOCAL.ID.SEEWO.COM"));
        assert!(origin_is_local("http://127.0.0.1:24300"));
        assert!(origin_is_local("http://[::1]:24300"));
        assert!(!origin_is_local("https://evil.example"));
        assert!(!origin_is_local("http://localhost.evil.example"));
        assert!(!origin_is_local("http://user@localhost:24300"));
        assert!(!origin_is_local("null"));
        assert!(!origin_is_local("file:///tmp/x.html"));

        assert_eq!(
            cors_decision(Some("http://localhost:24300"), None),
            CorsDecision::Allow {
                origin: "http://localhost:24300".to_string()
            }
        );
        assert_eq!(
            cors_decision(Some("http://localhost:24300"), Some("cross-site")),
            CorsDecision::Allow {
                origin: "http://localhost:24300".to_string()
            }
        );
        assert_eq!(
            cors_decision(Some("https://evil.example"), None),
            CorsDecision::ForbiddenOrigin
        );
        assert_eq!(
            cors_decision(None, Some("cross-site")),
            CorsDecision::ForbiddenOrigin
        );
        assert_eq!(
            cors_decision(None, Some("same-origin")),
            CorsDecision::NoCors
        );
        assert_eq!(cors_decision(None, None), CorsDecision::NoCors);
        assert_eq!(cors_decision(Some("  "), None), CorsDecision::NoCors);
    }

    #[test]
    fn route_resolution() {
        assert_eq!(
            resolve_route("GET", "/getData/SSOLOGIN"),
            SsoRoute::ListAccounts
        );
        assert_eq!(
            resolve_route("get", "/getdata/ssologin?x=1"),
            SsoRoute::ListAccounts
        );
        assert_eq!(
            resolve_route("GET", "/getData/SSOLOGIN/"),
            SsoRoute::ListAccounts
        );
        assert_eq!(
            resolve_route("GET", "/getData/SSOLOGIN/acc-1"),
            SsoRoute::AccountLogin("acc-1".to_string())
        );
        assert_eq!(
            resolve_route("GET", "/getData/SSOLOGIN/acc%2B1%20x?from=pc"),
            SsoRoute::AccountLogin("acc+1 x".to_string())
        );
        assert_eq!(resolve_route("GET", "/getData/SSOLOGOUT"), SsoRoute::Logout);
        assert_eq!(
            resolve_route("GET", "http://localhost:24300/getData/SSOLOGOUT?x=1"),
            SsoRoute::Logout
        );
        assert_eq!(resolve_route("POST", "/saveData"), SsoRoute::SaveData);
        assert_eq!(resolve_route("POST", "/saveData/"), SsoRoute::SaveData);
        assert_eq!(resolve_route("post", "/savedata"), SsoRoute::SaveData);
        assert_eq!(
            resolve_route("OPTIONS", "/getData/SSOLOGIN"),
            SsoRoute::Preflight
        );
        assert_eq!(
            resolve_route("OPTIONS", "/whatever"),
            SsoRoute::Preflight
        );
        assert_eq!(resolve_route("GET", "/nope"), SsoRoute::NotFound);
        assert_eq!(resolve_route("DELETE", "/getData/SSOLOGIN"), SsoRoute::NotFound);
        assert_eq!(resolve_route("GET", "/saveData"), SsoRoute::NotFound);
        assert_eq!(resolve_route("POST", "/getData/SSOLOGIN"), SsoRoute::NotFound);
        assert_eq!(
            resolve_route("GET", "/getData/SSOLOGIN/"),
            SsoRoute::ListAccounts
        );
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("acc%2B1"), "acc+1");
        assert_eq!(percent_decode("%E4%B8%AD%E6%96%87"), "中文");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("bad%ZZ"), "bad%ZZ");
        assert_eq!(percent_decode("trail%2"), "trail%2");
        assert_eq!(percent_decode("a%20b"), "a b");
    }

    #[test]
    fn rate_limiter_window() {
        let limiter = SsoRateLimiter::new();
        let base = Instant::now();
        for _ in 0..SSO_RATE_LIMIT_PER_MINUTE {
            assert!(limiter.check_at("127.0.0.1", base));
        }
        assert!(!limiter.check_at("127.0.0.1", base));
        // 其他 remote key 不受影响
        assert!(limiter.check_at("127.0.0.2", base));
        // 窗口滑过后恢复
        assert!(limiter.check_at("127.0.0.1", base + Duration::from_secs(61)));
        // 再次填满窗口（上面已消耗 1 次）
        for _ in 0..(SSO_RATE_LIMIT_PER_MINUTE - 1) {
            assert!(limiter.check_at("127.0.0.1", base + Duration::from_secs(61)));
        }
        assert!(!limiter.check_at("127.0.0.1", base + Duration::from_secs(61)));
    }

    fn meta(method: &str, target: &str) -> SsoRequestMeta {
        SsoRequestMeta {
            method: method.to_string(),
            target: target.to_string(),
            host: Some("localhost:24300".to_string()),
            origin: None,
            sec_fetch_site: None,
            remote_key: "127.0.0.1".to_string(),
            remote_is_loopback: true,
        }
    }

    #[test]
    fn evaluate_valid_route() {
        let limiter = SsoRateLimiter::new();
        match evaluate_request(&meta("GET", "/getData/SSOLOGIN"), &limiter) {
            SsoDecision::Route {
                route,
                allow_origin,
            } => {
                assert_eq!(route, SsoRoute::ListAccounts);
                assert!(allow_origin.is_none());
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_preflight() {
        let limiter = SsoRateLimiter::new();
        match evaluate_request(&meta("OPTIONS", "/getData/SSOLOGIN"), &limiter) {
            SsoDecision::Preflight { allow_origin } => assert!(allow_origin.is_none()),
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_rejects_non_loopback() {
        let limiter = SsoRateLimiter::new();
        let mut m = meta("GET", "/getData/SSOLOGIN");
        m.remote_is_loopback = false;
        match evaluate_request(&m, &limiter) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 403);
                let body = resp.body.expect("json body");
                assert_eq!(body["message"], "forbidden_remote");
                assert_eq!(body["statusCode"], "403");
                assert!(body.get("detail").is_none());
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_rejects_bad_and_missing_host() {
        let mut m = meta("GET", "/getData/SSOLOGIN");
        m.host = Some("evil.com:24300".to_string());
        match evaluate_request(&m, &SsoRateLimiter::new()) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 404);
                let body = resp.body.expect("json body");
                assert_eq!(body["message"], "not_found");
            }
            other => panic!("unexpected decision: {other:?}"),
        }

        let mut m2 = meta("GET", "/getData/SSOLOGIN");
        m2.host = None;
        match evaluate_request(&m2, &SsoRateLimiter::new()) {
            SsoDecision::Reject(resp) => assert_eq!(resp.status_code, 404),
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_cors() {
        let limiter = SsoRateLimiter::new();

        let mut allowed = meta("GET", "/getData/SSOLOGIN");
        allowed.origin = Some("http://localhost:24300".to_string());
        match evaluate_request(&allowed, &limiter) {
            SsoDecision::Route { allow_origin, .. } => {
                assert_eq!(
                    allow_origin.as_deref(),
                    Some("http://localhost:24300")
                );
            }
            other => panic!("unexpected decision: {other:?}"),
        }

        let mut forbidden = meta("GET", "/getData/SSOLOGIN");
        forbidden.origin = Some("https://evil.example".to_string());
        match evaluate_request(&forbidden, &limiter) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 403);
                assert!(resp.header("Access-Control-Allow-Origin").is_none());
                let body = resp.body.expect("json body");
                assert_eq!(body["message"], "forbidden_origin");
            }
            other => panic!("unexpected decision: {other:?}"),
        }

        let mut cross_site = meta("GET", "/getData/SSOLOGIN");
        cross_site.sec_fetch_site = Some("cross-site".to_string());
        match evaluate_request(&cross_site, &limiter) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 403);
                let body = resp.body.expect("json body");
                assert_eq!(body["message"], "forbidden_origin");
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_unknown_path_is_404_with_cors() {
        let mut m = meta("GET", "/nope");
        m.origin = Some("http://localhost:24300".to_string());
        match evaluate_request(&m, &SsoRateLimiter::new()) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 404);
                assert_eq!(
                    resp.header("Access-Control-Allow-Origin"),
                    Some("http://localhost:24300")
                );
                assert_eq!(resp.header("Vary"), Some("Origin"));
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn evaluate_rate_limits_to_429() {
        let limiter = SsoRateLimiter::new();
        for _ in 0..SSO_RATE_LIMIT_PER_MINUTE {
            assert!(matches!(
                evaluate_request(&meta("GET", "/getData/SSOLOGIN"), &limiter),
                SsoDecision::Route { .. }
            ));
        }
        match evaluate_request(&meta("GET", "/getData/SSOLOGIN"), &limiter) {
            SsoDecision::Reject(resp) => {
                assert_eq!(resp.status_code, 429);
                let body = resp.body.expect("json body");
                assert_eq!(body["message"], "too_many_requests");
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn response_builders() {
        let body = login_success_body("tk");
        assert_eq!(body["message"], "success");
        assert_eq!(body["statusCode"], "200");
        assert_eq!(body["data"]["pt_token"], "tk");

        let resp = http_login_success("tk", None);
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body.as_ref().unwrap()["data"]["pt_token"], "tk");
        assert_eq!(
            resp.header("Set-Cookie"),
            Some("pt_token=tk; Path=/; HttpOnly; SameSite=Lax")
        );
        assert_eq!(resp.header("X-Auth-Token"), Some("tk"));
        assert_eq!(
            resp.header("Content-Type"),
            Some("application/json; charset=utf-8")
        );

        let with_cors = http_ok(Some("http://localhost:24300".to_string()));
        assert_eq!(
            with_cors.header("Access-Control-Allow-Origin"),
            Some("http://localhost:24300")
        );
        assert_eq!(with_cors.header("Vary"), Some("Origin"));
        assert_eq!(with_cors.body.as_ref().unwrap()["message"], "success");

        let err = http_error(401, ERR_LOGIN_FAILED, Some("密码错误"), None);
        assert_eq!(err.status_code, 401);
        assert_eq!(err.body.as_ref().unwrap()["detail"], "密码错误");

        let no_detail = error_body("login_failed", 401, Some(""));
        assert!(no_detail.get("detail").is_none());
        let none_detail = error_body("login_failed", 401, None);
        assert!(none_detail.get("detail").is_none());
    }

    #[test]
    fn list_response_and_preflight() {
        let empty = http_list_accounts(&[], None);
        assert_eq!(empty.status_code, 200);
        let body = empty.body.as_ref().unwrap();
        assert_eq!(body["data"].as_array().unwrap().len(), 0);
        assert_eq!(body["statusCode"], "200");

        let resp = preflight_response(Some("http://localhost:24300".to_string()));
        assert_eq!(resp.status_code, 200);
        assert!(resp.body.is_none());
        assert_eq!(
            resp.header("Access-Control-Allow-Methods"),
            Some("GET, POST, DELETE, OPTIONS")
        );
        assert_eq!(
            resp.header("Access-Control-Allow-Headers"),
            Some("Content-Type, Authorization")
        );
        assert_eq!(
            resp.header("Access-Control-Allow-Origin"),
            Some("http://localhost:24300")
        );
        assert!(resp.header("Content-Type").is_none());
    }

    fn account(id: &str, display_name: &str, username: &str) -> SeewoAccount {
        SeewoAccount {
            id: id.to_string(),
            display_name: display_name.to_string(),
            username: username.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn account_view_falls_back_in_order() {
        let mut acc = account("acc-1", "", "zhangsan");
        acc.user_info = Some(SeewoUserInfo {
            nick_name: "N".into(),
            real_name: "R".into(),
            photo_url: "P".into(),
            ..Default::default()
        });
        let view = SsoAccountView::from_account(&acc);
        assert_eq!(view.id, "acc-1");
        assert_eq!(view.nickname, "N");
        assert_eq!(view.username, "R");
        assert_eq!(view.photo_url, "P");

        let view2 = SsoAccountView::from_account(&account("acc-2", "D", "u2"));
        assert_eq!(view2.nickname, "D");
        assert_eq!(view2.username, "D");
        assert_eq!(view2.photo_url, "");

        let mut acc3 = account("acc-3", "", "u3");
        acc3.user_info = Some(SeewoUserInfo {
            nick_name: String::new(),
            real_name: String::new(),
            ..Default::default()
        });
        let view3 = SsoAccountView::from_account(&acc3);
        assert_eq!(view3.nickname, "u3");
        assert_eq!(view3.username, "u3");

        let json = view.to_json();
        assert_eq!(json["pt_nickname"], "N");
        assert_eq!(json["pt_appid"], "acc-1");
        assert_eq!(json["pt_userid"], "acc-1");
        assert_eq!(json["pt_username"], "R");
        assert_eq!(json["pt_photourl"], "P");
    }

    #[test]
    fn error_code_constants_match_csharp_names() {
        assert_eq!(ERR_LOGIN_FAILED, "login_failed");
        assert_eq!(ERR_QR_TOKEN_INVALID, "qr_token_invalid");
        assert_eq!(ERR_QR_CREDENTIAL_MISSING, "qr_credential_missing");
        assert_eq!(ERR_TOO_MANY_REQUESTS, "too_many_requests");
        assert_eq!(ERR_FORBIDDEN_REMOTE, "forbidden_remote");
        assert_eq!(ERR_FORBIDDEN_ORIGIN, "forbidden_origin");
        assert_eq!(ERR_NOT_FOUND, "not_found");
        assert_eq!(ERR_USER_NOT_FOUND, "user_not_found");
        // 保持 SeewoAccount 的保活字段可用（编译期检查）
        let acc = SeewoAccount {
            keep_alive: crate::auth::AccountKeepAliveState::default(),
            ..Default::default()
        };
        assert_eq!(acc.keep_alive.health_state, crate::auth::HealthState::Unknown);
    }
}
