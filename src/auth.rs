//! 希沃账号认证核心，移植自 C# 版 `Core/SeewoAuthService.cs`。
//!
//! 覆盖：
//! - 账号密码登录：`password = md5(明文)` 后 JSON 提交，解析 token / 错误码 / 消息
//! - 用户信息查询（`/api/v2/user/info`）
//! - 当前 token 校验（`id.seewo.com/auth/checkToken`）与 token 换发（`.../{token}/exchange`）
//! - 扫码登录结果接入、会话恢复、会话归属比对
//! - 多账号轮换（`SeewoUserListRotation`）与保活状态/退避策略
//!
//! 与 C# 的差异（接入层需知悉）：
//! - 未移植 `Core/NetworkRoute.cs` 的系统代理探测与“代理失败回退直连”。需要时给
//!   `reqwest::Client` 配置 `.proxy(...)`；默认 reqwest 只读取环境变量代理，不走
//!   Windows 系统代理（C# `HttpClient` 默认走系统代理）。
//! - 无 CancellationToken：可用 `tokio::select!` / `futures::select` 在外部取消。
//! - 密码加密存储（DPAPI + AES-256-GCM）未移植；`SeewoAccount.password` 为明文占位，
//!   与当前 Rust 版 `config.rs` 的 `Account.password` 一致。
//! - 日志脱敏只提供“请求/响应体脱敏”的纯函数，不在本模块内打日志。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::qr::{QrErrorKind, QrLoginClient, QrLoginOutcome};

pub const SEEWO_EDU_BASE: &str = "https://edu.seewo.com";
pub const LOGIN_URL: &str = "https://edu.seewo.com/api/v1/auth/login";
pub const USER_INFO_URL: &str = "https://edu.seewo.com/api/v2/user/info";
pub const TOKEN_EXCHANGE_URL: &str =
    "https://account.seewo.com/seewo-account/api/v1/auth/";

/// 登录/用户信息接口里 `x-auth-app` 的值（C# `AUTH_APP`）。
pub const AUTH_APP: &str = "EasiNoteAndroid";
/// 登录/换发接口 Cookie 里的 `x-auth-app` 值（C# 写死 `EasiNote5`）。
pub const LOGIN_AUTH_APP: &str = "EasiNote5";
pub const AUTH_REFER: &str = "EnAppAndroid";
pub const USER_AGENT: &str = "okhttp/3.12.12";
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// ===========================================================================
// 基础数据类型
// ===========================================================================

/// 希沃用户信息。字段与 C# `Core/Models.cs` 的 `SeewoUserInfo` 对齐。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SeewoUserInfo {
    #[serde(alias = "NickName")]
    pub nick_name: String,
    #[serde(alias = "RealName")]
    pub real_name: String,
    #[serde(alias = "UserName")]
    pub user_name: String,
    #[serde(alias = "Phone")]
    pub phone: String,
    #[serde(alias = "PhotoUrl")]
    pub photo_url: String,
    #[serde(alias = "UnitName")]
    pub unit_name: String,
    #[serde(alias = "StageName")]
    pub stage_name: String,
    #[serde(alias = "SubjectName")]
    pub subject_name: String,
    #[serde(alias = "AccountId")]
    pub account_id: String,
    #[serde(alias = "Uid", alias = "UID")]
    pub uid: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeewoFailureKind {
    None,
    Credential,
    Network,
    Server,
    Captcha,
    Unknown,
}

/// 带分类的错误（等价于 C# 里成功时的 `SeewoLoginResult` 失败分支）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    pub message: String,
    pub kind: SeewoFailureKind,
}

impl AuthError {
    pub fn new(kind: SeewoFailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// 登录/校验/换发的结果。字段对应 C# `SeewoLoginResult`。
#[derive(Debug, Clone)]
pub struct SeewoLoginResult {
    pub success: bool,
    pub token: Option<String>,
    pub error_message: Option<String>,
    pub failure_kind: SeewoFailureKind,
    pub user_info: Option<SeewoUserInfo>,
}

impl SeewoLoginResult {
    pub fn ok(token: String, user_info: Option<SeewoUserInfo>) -> Self {
        Self {
            success: true,
            token: Some(token),
            error_message: None,
            failure_kind: SeewoFailureKind::None,
            user_info,
        }
    }

    pub fn failure(kind: SeewoFailureKind, message: impl Into<String>) -> Self {
        Self {
            success: false,
            token: None,
            error_message: Some(message.into()),
            failure_kind: kind,
            user_info: None,
        }
    }
}

// ===========================================================================
// 纯逻辑：编码 / 签名 / 请求构造 / 响应解析 / 错误分类
// ===========================================================================

/// 与 .NET `Uri.EscapeDataString` 一致的百分号编码（RFC 3986 unreserved 不编码）。
pub fn escape_data_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// 小写 hex 的 MD5（C# 用 `BitConverter.ToString(md5.ComputeHash(...)).Replace("-", "").ToLowerInvariant()`）。
pub fn md5_hex(input: &str) -> String {
    let digest = md5_digest(input.as_bytes());
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// C# `Guid.NewGuid().ToString("N")`：32 位小写 hex。仅用于请求追踪，无安全用途。
pub fn new_trace_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{nanos:x}-{n:x}-{}", std::process::id());
    md5_hex(&seed)
}

/// 登录请求体：`{username, password: md5(password), captcha: null, phoneCountryCode: ""}`。
pub fn build_login_body(username: &str, password: &str) -> Value {
    serde_json::json!({
        "username": username,
        "password": md5_hex(password),
        "captcha": Value::Null,
        "phoneCountryCode": "",
    })
}

/// 在 `Value` 上大小写不敏感地取属性（C# 的 JSON 读取都是大小写不敏感）。
pub(crate) fn get_ci<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = value.as_object()?;
    if let Some(v) = obj.get(key) {
        return Some(v);
    }
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

pub(crate) fn get_json_string(value: &Value, key: &str) -> Option<String> {
    get_ci(value, key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// 数字或数字字符串（C# `GetJsonInt`）。
pub(crate) fn get_json_int(value: &Value, key: &str) -> Option<i64> {
    match get_ci(value, key)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// `message`，否则 `msg`（跳过空串）。
pub fn read_api_message(value: &Value) -> Option<String> {
    get_json_string(value, "message")
        .filter(|s| !s.is_empty())
        .or_else(|| get_json_string(value, "msg").filter(|s| !s.is_empty()))
}

pub fn classify_business_error(message: &str) -> SeewoFailureKind {
    let lower = message.to_lowercase();
    if lower.contains("验证码") || lower.contains("captcha") {
        return SeewoFailureKind::Captcha;
    }
    const SERVER_HINTS: [&str; 8] = [
        "频繁",
        "稍后",
        "稍候",
        "风控",
        "限流",
        "too many",
        "try again",
        "frequent",
    ];
    if SERVER_HINTS.iter().any(|hint| lower.contains(hint)) {
        return SeewoFailureKind::Server;
    }
    SeewoFailureKind::Credential
}

pub fn classify_http_status(status: u16) -> SeewoFailureKind {
    match status {
        401 | 403 => SeewoFailureKind::Credential,
        408 | 425 => SeewoFailureKind::Network,
        429 => SeewoFailureKind::Server,
        s if s >= 500 => SeewoFailureKind::Server,
        _ => SeewoFailureKind::Unknown,
    }
}

/// 解析登录接口响应体。成功返回 token（尚不含用户信息）。
pub fn parse_login_response(body: &str) -> Result<String, AuthError> {
    let root: Value = serde_json::from_str(body).map_err(|_| {
        AuthError::new(
            SeewoFailureKind::Unknown,
            "登录接口返回了无法解析的数据",
        )
    })?;
    if !root.is_object() {
        return Err(AuthError::new(
            SeewoFailureKind::Unknown,
            "登录接口返回了无法解析的数据",
        ));
    }

    let error_code =
        get_json_int(&root, "error_code").or_else(|| get_json_int(&root, "code"));
    if let Some(code) = error_code {
        if code != 0 {
            let message = read_api_message(&root).unwrap_or_default();
            return Err(AuthError::new(
                classify_business_error(&message),
                format!("{message}（错误码 {code}）"),
            ));
        }
    }

    let data = get_ci(&root, "data").filter(|d| d.is_object());
    let token = data
        .and_then(|d| get_json_string(d, "token"))
        .filter(|t| !t.is_empty())
        .or_else(|| {
            get_json_string(&root, "token").filter(|t| !t.is_empty())
        });
    token.ok_or_else(|| {
        AuthError::new(
            SeewoFailureKind::Credential,
            read_api_message(&root)
                .unwrap_or_else(|| "登录接口未返回登录令牌，请检查账号与密码".to_string()),
        )
    })
}

/// 解析用户信息接口的 `data` 对象。
pub fn parse_user_info(data: &Value) -> SeewoUserInfo {
    let s = |key: &str| get_json_string(data, key).unwrap_or_default();
    SeewoUserInfo {
        nick_name: s("nickName"),
        real_name: s("realName"),
        user_name: s("username"),
        phone: s("phone"),
        photo_url: s("photoUrl"),
        unit_name: s("unitName"),
        stage_name: s("stageName"),
        subject_name: s("subjectName"),
        account_id: s("accountId"),
        uid: s("uid"),
    }
}

/// token 换发 URL：`{TOKEN_EXCHANGE_URL}{Uri.EscapeDataString(oldToken)}/exchange`。
pub fn build_exchange_url(old_token: &str) -> String {
    format!(
        "{TOKEN_EXCHANGE_URL}{}/exchange",
        escape_data_string(old_token)
    )
}

/// 解析 token 换发响应：优先 `data.token`，其次根 `token`；失败时取 API message。
pub fn parse_token_exchange(body: &str) -> Result<String, AuthError> {
    let root: Value = serde_json::from_str(body).map_err(|_| {
        AuthError::new(
            SeewoFailureKind::Unknown,
            "Token 换发接口返回了无法解析的数据",
        )
    })?;
    let data = get_ci(&root, "data").filter(|d| d.is_object());
    let token = data
        .and_then(|d| get_json_string(d, "token"))
        .filter(|t| !t.is_empty())
        .or_else(|| get_json_string(&root, "token").filter(|t| !t.is_empty()));
    token.ok_or_else(|| {
        AuthError::new(
            SeewoFailureKind::Credential,
            read_api_message(&root).unwrap_or_else(|| "Token 换发失败".to_string()),
        )
    })
}

/// 日志脱敏：字段名包含 token / access / cookie / password / phone（忽略大小写）的值替换为 `***`。
pub fn sanitize_json_for_log(json: &str) -> String {
    fn walk(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    let lower = key.to_ascii_lowercase();
                    let sensitive = ["token", "access", "cookie", "password", "phone"]
                        .iter()
                        .any(|k| lower.contains(k));
                    if sensitive {
                        *val = Value::String("***".to_string());
                    } else {
                        walk(val);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item);
                }
            }
            _ => {}
        }
    }

    match serde_json::from_str::<Value>(json) {
        Ok(mut value) => {
            walk(&mut value);
            value.to_string()
        }
        Err(_) => "<非 JSON 内容>".to_string(),
    }
}

// ===========================================================================
// 会话（纯状态，便于单测）
// ===========================================================================

/// 当前登录会话：token + 用户信息。等价于 C# `SeewoAuthService` 的 `_token` / `_userInfo`。
#[derive(Debug, Clone, Default)]
pub struct SeewoSession {
    pub token: Option<String>,
    pub user_info: Option<SeewoUserInfo>,
}

impl SeewoSession {
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref().filter(|t| !t.is_empty())
    }

    pub fn is_logged_in(&self) -> bool {
        self.token().is_some()
    }

    pub fn current_login_result(&self) -> SeewoLoginResult {
        match self.token() {
            Some(token) => SeewoLoginResult::ok(token.to_string(), self.user_info.clone()),
            None => {
                SeewoLoginResult::failure(SeewoFailureKind::Credential, "没有可用的登录令牌")
            }
        }
    }

    /// 接入扫码登录结果（C# `AcceptQrLogin`）。token 为空返回 false。
    pub fn accept_qr_login(&mut self, outcome: QrLoginOutcome) -> bool {
        if outcome.token.is_empty() {
            return false;
        }
        self.token = Some(outcome.token);
        self.user_info = Some(outcome.user_info);
        true
    }

    /// 恢复已持久化的扫码会话（C# `RestoreQrSession(token, userInfo)`）。
    /// `token` 为 None/空串时清空 token。
    pub fn restore_qr_session(&mut self, token: Option<&str>, user_info: Option<SeewoUserInfo>) {
        self.token = token
            .filter(|t| !t.is_empty())
            .map(|t| t.to_string());
        self.user_info = user_info;
    }

    pub fn logout(&mut self) {
        self.token = None;
        self.user_info = None;
    }

    /// 当前会话是否属于给定账号（C# `IsSessionFor`）：
    /// 双方 accountId 都非空则比 accountId；否则双方 userName 都非空则比 userName；否则 false。
    pub fn is_session_for(&self, account_user_info: Option<&SeewoUserInfo>) -> bool {
        if !self.is_logged_in() {
            return false;
        }
        let Some(session) = self.user_info.as_ref() else {
            return false;
        };
        let Some(account) = account_user_info else {
            return false;
        };
        if !session.account_id.is_empty() && !account.account_id.is_empty() {
            return session.account_id == account.account_id;
        }
        if !session.user_name.is_empty() && !account.user_name.is_empty() {
            return session.user_name == account.user_name;
        }
        false
    }
}

// ===========================================================================
// 认证服务（异步 HTTP）
// ===========================================================================

/// 异步认证客户端。对应 C# `SeewoAuthService`。
#[derive(Debug, Clone)]
pub struct SeewoAuthService {
    client: reqwest::Client,
    qr: QrLoginClient,
    session: SeewoSession,
}

impl Default for SeewoAuthService {
    fn default() -> Self {
        Self::new()
    }
}

impl SeewoAuthService {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            qr: QrLoginClient::new(),
            session: SeewoSession::default(),
        }
    }

    pub fn session(&self) -> &SeewoSession {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut SeewoSession {
        &mut self.session
    }

    /// 恢复已保存的扫码会话（供 SSO / 保活使用）。
    pub fn restore_qr_session(&mut self, token: Option<&str>, user_info: Option<SeewoUserInfo>) {
        self.session.restore_qr_session(token, user_info);
    }

    pub fn token(&self) -> Option<&str> {
        self.session.token()
    }

    pub fn user_info(&self) -> Option<&SeewoUserInfo> {
        self.session.user_info.as_ref()
    }

    pub fn is_logged_in(&self) -> bool {
        self.session.is_logged_in()
    }

    /// 账号密码登录。成功时会再查一次用户信息（失败不影响 token）。
    pub async fn login_async(&mut self, username: &str, password: &str) -> SeewoLoginResult {
        let body = build_login_body(username, password);
        let response = self
            .client
            .post(LOGIN_URL)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header("X-APM-TraceId", new_trace_id())
            .header(
                reqwest::header::COOKIE,
                format!("x-auth-app={LOGIN_AUTH_APP}; x-auth-token="),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json; charset=utf-8")
            .json(&body)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await;

        let response = match response {
            Ok(r) => r,
            Err(e) => {
                let message = if e.is_timeout() {
                    "请求超时".to_string()
                } else {
                    format!("网络连接失败：{e}")
                };
                return SeewoLoginResult::failure(SeewoFailureKind::Network, message);
            }
        };

        let status = response.status().as_u16();
        let text = match response.text().await {
            Ok(t) => t,
            Err(e) => {
                return SeewoLoginResult::failure(
                    SeewoFailureKind::Network,
                    format!("网络请求失败：{e}"),
                )
            }
        };

        if !(200..300).contains(&status) {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| read_api_message(&v))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return SeewoLoginResult::failure(classify_http_status(status), message);
        }

        match parse_login_response(&text) {
            Ok(token) => {
                self.session.token = Some(token.clone());
                let user_info = self.fetch_user_info_async().await;
                SeewoLoginResult::ok(token, user_info)
            }
            Err(err) => SeewoLoginResult::failure(err.kind, err.message),
        }
    }

    /// 用当前 token 查询用户信息；失败返回 None（且不改动已保存的 user_info）。
    pub async fn fetch_user_info_async(&mut self) -> Option<SeewoUserInfo> {
        let token = self.session.token()?.to_string();
        let response = self
            .client
            .get(USER_INFO_URL)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header("X-auth-refer", AUTH_REFER)
            .header("X-Crypto-Version", "1")
            .header(
                reqwest::header::COOKIE,
                format!("x-auth-app={AUTH_APP}; x-auth-token={token}"),
            )
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let text = response.text().await.ok()?;
        let root: Value = serde_json::from_str(&text).ok()?;
        if !root.is_object() {
            return None;
        }
        let code = get_json_int(&root, "error_code")
            .or_else(|| get_json_int(&root, "code"))
            .unwrap_or(0);
        if code != 0 {
            return None;
        }
        let data = get_ci(&root, "data").filter(|d| d.is_object())?;
        let info = parse_user_info(data);
        self.session.user_info = Some(info.clone());
        Some(info)
    }

    /// 校验当前 token（C# `ValidateCurrentTokenAsync`）：通过 `checkToken` 换回账号令牌与用户信息。
    pub async fn validate_current_token_async(&mut self) -> SeewoLoginResult {
        let Some(token) = self.session.token().map(|t| t.to_string()) else {
            return SeewoLoginResult::failure(SeewoFailureKind::Credential, "没有可用的登录令牌");
        };

        let checked = self.qr.check_token_async(&token).await;
        match checked {
            Ok(outcome) => {
                if outcome.token.is_empty() {
                    return SeewoLoginResult::failure(SeewoFailureKind::Credential, "Token 已失效");
                }
                self.session.token = Some(outcome.token.clone());
                self.session.user_info = Some(outcome.user_info.clone());
                SeewoLoginResult::ok(outcome.token, Some(outcome.user_info))
            }
            Err(err) => match err.kind {
                QrErrorKind::Timeout => {
                    SeewoLoginResult::failure(SeewoFailureKind::Network, "Token 校验超时")
                }
                QrErrorKind::Cancelled => {
                    SeewoLoginResult::failure(SeewoFailureKind::Network, "已取消")
                }
                QrErrorKind::Network => {
                    SeewoLoginResult::failure(SeewoFailureKind::Network, err.message)
                }
                QrErrorKind::Credential => {
                    SeewoLoginResult::failure(SeewoFailureKind::Credential, err.message)
                }
                QrErrorKind::Protocol => {
                    SeewoLoginResult::failure(SeewoFailureKind::Unknown, err.message)
                }
            },
        }
    }

    /// 换发（刷新）当前 token（C# `ExchangeCurrentTokenAsync`）：GET `.../{token}/exchange`。
    pub async fn exchange_current_token_async(&mut self) -> SeewoLoginResult {
        let Some(old_token) = self.session.token().map(|t| t.to_string()) else {
            return SeewoLoginResult::failure(SeewoFailureKind::Credential, "没有可用的登录令牌");
        };

        let url = build_exchange_url(&old_token);
        let response = self
            .client
            .get(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header("x-auth-app", LOGIN_AUTH_APP)
            .header(
                reqwest::header::COOKIE,
                format!("x-auth-app={LOGIN_AUTH_APP}"),
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await;

        let response = match response {
            Ok(r) => r,
            Err(e) => {
                let message = if e.is_timeout() {
                    "Token 换发超时".to_string()
                } else {
                    format!("网络请求失败：{e}")
                };
                return SeewoLoginResult::failure(SeewoFailureKind::Network, message);
            }
        };

        let status = response.status().as_u16();
        let text = match response.text().await {
            Ok(t) => t,
            Err(e) => {
                return SeewoLoginResult::failure(
                    SeewoFailureKind::Network,
                    format!("网络请求失败：{e}"),
                )
            }
        };

        if !(200..300).contains(&status) {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| read_api_message(&v))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return SeewoLoginResult::failure(classify_http_status(status), message);
        }

        match parse_token_exchange(&text) {
            Ok(new_token) => {
                self.session.token = Some(new_token.clone());
                let user_info = self.fetch_user_info_async().await;
                SeewoLoginResult::ok(new_token, user_info)
            }
            Err(err) => SeewoLoginResult::failure(err.kind, err.message),
        }
    }
}

// ===========================================================================
// 轮换：多账号列表按组轮换（C# `SeewoUserListRotationService`）
// ===========================================================================

pub const DEFAULT_ROTATION_GROUP_SIZE: usize = 6;
pub const ROTATION_WINDOW: Duration = Duration::from_secs(10);

/// 轮换只关心账号的 username，方便同时适配 `config::Account` 与运行期账号。
pub trait RotatableAccount: Clone {
    fn username(&self) -> &str;
}

impl RotatableAccount for crate::config::Account {
    fn username(&self) -> &str {
        &self.username
    }
}

/// 运行期账号（网关 / 轮换 / 保活共用）。对应 C# `Core/Models.cs` 的 `SeewoAccount` 的核心字段。
#[derive(Debug, Clone, Default)]
pub struct SeewoAccount {
    pub id: String,
    pub display_name: String,
    pub username: String,
    /// 明文占位：C# 存的是 DPAPI 保护后的密文，扫码账号为空串。
    pub password: String,
    /// 扫码凭据 id（C# `QrCredentialId`）；会话持久化未移植，目前仅用于标识。
    pub qr_credential_id: Option<String>,
    /// 从 QQrSessionStore 恢复出的 token 占位（见 `QrSessionStore` 未移植说明）。
    pub qr_session_token: Option<String>,
    pub user_info: Option<SeewoUserInfo>,
    pub request_count: u64,
    pub last_request_at_utc: Option<DateTime<Utc>>,
    pub keep_alive: AccountKeepAliveState,
}

impl RotatableAccount for SeewoAccount {
    fn username(&self) -> &str {
        &self.username
    }
}

/// C# `SeewoUserListRotationService.NormalizeGroupSize`：只接受 4 或 6，其余回落 6。
pub fn normalize_group_size(configured_group_size: i64) -> usize {
    if configured_group_size == 4 {
        4
    } else {
        DEFAULT_ROTATION_GROUP_SIZE
    }
}

pub fn rotation_group_count(account_count: usize, group_size: usize) -> usize {
    if account_count == 0 || group_size == 0 {
        0
    } else {
        (account_count + group_size - 1) / group_size
    }
}

#[derive(Debug, Clone)]
pub struct RotationSelection<T> {
    pub accounts: Vec<T>,
    pub group_index: usize,
    /// 本次调用是否在轮换窗口内切到了不同的组。
    pub changed: bool,
}

#[derive(Debug, Default)]
struct RotationInner {
    group_index: usize,
    first_request_at: Option<Instant>,
    last_rotation_at: Option<Instant>,
}

/// 账号列表轮换器。语义照 C#：
/// - 先过滤 username 为空的账号；总数不超过组大小则不轮换（永远返回全部，组号 0）。
/// - 否则：距本轮第一次请求不超过 10 秒时，每次调用把组号 +1（对组数取模）；
///   超过 10 秒则重置回第 0 组并重新开窗。
#[derive(Debug, Default)]
pub struct SeewoUserListRotation {
    inner: Mutex<RotationInner>,
}

impl SeewoUserListRotation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn select_accounts_for_request<T: RotatableAccount>(
        &self,
        all_accounts: &[T],
        configured_group_size: i64,
    ) -> RotationSelection<T> {
        let eligible: Vec<T> = all_accounts
            .iter()
            .filter(|a| !a.username().trim().is_empty())
            .cloned()
            .collect();
        let group_size = normalize_group_size(configured_group_size);

        if eligible.len() <= group_size {
            return RotationSelection {
                accounts: eligible,
                group_index: 0,
                changed: false,
            };
        }

        let groups = rotation_group_count(eligible.len(), group_size).max(1);
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let within_window = inner
            .first_request_at
            .map_or(false, |t| now.duration_since(t) <= ROTATION_WINDOW);
        let previous_index = inner.group_index;
        let group_index = if within_window {
            (previous_index + 1) % groups
        } else {
            0
        };
        inner.group_index = group_index;
        if !within_window {
            inner.first_request_at = Some(now);
        }
        inner.last_rotation_at = Some(now);

        let start = group_index * group_size;
        let accounts = eligible.into_iter().skip(start).take(group_size).collect();
        RotationSelection {
            accounts,
            group_index,
            changed: within_window && group_index != previous_index,
        }
    }

    /// 最近一次选中的组号（未轮换过为 0）。
    pub fn current_group_index(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .group_index
    }

    pub fn last_rotation_at(&self) -> Option<Instant> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_rotation_at
    }
}

// ===========================================================================
// 保活：状态与策略（C# `App.KeepAlive.cs` 的数据部分）
// ===========================================================================

pub const KEEPALIVE_TICK: Duration = Duration::from_secs(5 * 60);
pub const QR_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15 * 60);
pub const PASSWORD_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
pub const CAPTCHA_RETRY_DELAY: Duration = Duration::from_secs(2 * 60 * 60);
pub const LOGIN_FAILURE_COOLDOWN: Duration = Duration::from_secs(60);
pub const KEEPALIVE_BAD_RETRY_DELAY: Duration = Duration::from_secs(15 * 60);
pub const KEEPALIVE_TRANSIENT_BACKOFF_MINUTES: [u64; 4] = [1, 5, 15, 30];

/// 账号健康状态。C# 用字符串 `"ok" / "warn" / "bad" / ""`；这里 `""` 映射为 `Unknown`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    #[default]
    Unknown,
    Ok,
    Warn,
    Bad,
}

/// C# `SeewoAccount` 上与保活相关的字段。`DateTime<Utc>` 未开 chrono serde feature，
/// 因此本结构不派生 Serialize/Deserialize；持久化由接入层转换成字符串自行处理。
#[derive(Debug, Clone, Default)]
pub struct AccountKeepAliveState {
    pub last_token_exchange_at_utc: Option<DateTime<Utc>>,
    pub health_state: HealthState,
    pub health_message: String,
    pub last_health_check_at_utc: Option<DateTime<Utc>>,
    pub next_retry_at_utc: Option<DateTime<Utc>>,
    pub transient_failure_count: u32,
}

fn chrono_duration(duration: Duration) -> chrono::Duration {
    chrono::Duration::from_std(duration).unwrap_or_else(|_| chrono::Duration::seconds(0))
}

pub fn humanize_minutes(delay: Duration) -> String {
    format!("{} 分钟", (delay.as_secs() / 60).max(1))
}

/// 网络/服务端失败的第 N 次退避：1、5、15、30 分钟（之后维持 30 分钟）。
pub fn keep_alive_transient_backoff(failure_count: u32) -> Duration {
    let index = failure_count.saturating_sub(1).min(3) as usize;
    Duration::from_secs(KEEPALIVE_TRANSIENT_BACKOFF_MINUTES[index] * 60)
}

/// 扫码账号 15 分钟，密码账号 6 小时。
pub fn keep_alive_interval(has_qr_credential: bool) -> Duration {
    if has_qr_credential {
        QR_KEEPALIVE_INTERVAL
    } else {
        PASSWORD_KEEPALIVE_INTERVAL
    }
}

/// 是否已到刷新间隔。
pub fn should_refresh_now(
    now: DateTime<Utc>,
    last_token_exchange_at_utc: Option<DateTime<Utc>>,
    interval: Duration,
) -> bool {
    last_token_exchange_at_utc
        .map_or(true, |t| now.signed_duration_since(t) >= chrono_duration(interval))
}

/// 是否仍在失败退避窗口内（`now < next_retry_at_utc`）。
pub fn should_skip_due_to_retry(
    now: DateTime<Utc>,
    next_retry_at_utc: Option<DateTime<Utc>>,
) -> bool {
    next_retry_at_utc.map_or(false, |t| now < t)
}

/// bad 状态账号：非强制且距上次检查不足 15 分钟时跳过。
pub fn should_skip_bad_account(
    now: DateTime<Utc>,
    state: HealthState,
    last_health_check_at_utc: Option<DateTime<Utc>>,
    force: bool,
) -> bool {
    if force || state != HealthState::Bad {
        return false;
    }
    last_health_check_at_utc.map_or(false, |t| {
        now.signed_duration_since(t) < chrono_duration(KEEPALIVE_BAD_RETRY_DELAY)
    })
}

impl AccountKeepAliveState {
    /// 刷新成功（C#：HealthState="ok"、LastTokenExchangeAtUtc=now、清空重试状态与失败计数）。
    pub fn record_success(&mut self, now: DateTime<Utc>) {
        self.last_token_exchange_at_utc = Some(now);
        self.health_state = HealthState::Ok;
        self.health_message.clear();
        self.last_health_check_at_utc = Some(now);
        self.next_retry_at_utc = None;
        self.transient_failure_count = 0;
    }

    /// 命中验证码风控：约 2 小时后再试（C# 的 warn 文案）。
    pub fn record_captcha(&mut self, now: DateTime<Utc>) {
        self.health_state = HealthState::Warn;
        self.health_message = "希沃要求图片验证码（登录频率过高触发风控），约 2 小时后自动重试；也可在希沃白板里手动登录一次解除".to_string();
        self.last_health_check_at_utc = Some(now);
        self.next_retry_at_utc = Some(now + chrono_duration(CAPTCHA_RETRY_DELAY));
    }

    /// 网络/服务端失败：按 1/5/15/30 分钟退避，返回本次退避时长。
    /// 文案：`网络异常，{N}分钟后自动重试：{message}`。
    pub fn record_transient_failure(
        &mut self,
        now: DateTime<Utc>,
        message: &str,
    ) -> Duration {
        self.transient_failure_count = self.transient_failure_count.saturating_add(1);
        let delay = keep_alive_transient_backoff(self.transient_failure_count);
        self.health_state = HealthState::Warn;
        self.health_message = format!(
            "网络异常，{}后自动重试：{message}",
            humanize_minutes(delay)
        );
        self.last_health_check_at_utc = Some(now);
        self.next_retry_at_utc = Some(now + chrono_duration(delay));
        delay
    }

    /// 凭据类失败：第一次 warn（15 分钟后重试），第二次及以上 bad。
    pub fn record_credential_failure(&mut self, now: DateTime<Utc>, message: &str) {
        self.transient_failure_count = self.transient_failure_count.saturating_add(1);
        self.health_state = if self.transient_failure_count >= 2 {
            HealthState::Bad
        } else {
            HealthState::Warn
        };
        self.health_message = message.to_string();
        self.last_health_check_at_utc = Some(now);
        self.next_retry_at_utc = Some(now + chrono_duration(KEEPALIVE_BAD_RETRY_DELAY));
    }
}

// ===========================================================================
// MD5（避免新增 md5 crate；C# 用 System.Security.Cryptography.MD5）
// ===========================================================================

fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
        5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in message.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let o = i * 4;
            *word = u32::from_le_bytes([
                chunk[o],
                chunk[o + 1],
                chunk[o + 2],
                chunk[o + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64usize {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ===========================================================================
// 测试（纯逻辑，不访问网络）
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn md5_matches_known_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex("123456"), "e10adc3949ba59abbe56e057f20f883e");
        assert_eq!(
            md5_hex("message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn trace_id_is_32_lower_hex() {
        let id = new_trace_id();
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn login_body_contains_hashed_password() {
        let body = build_login_body("13800000000", "123456");
        assert_eq!(body["username"], "13800000000");
        assert_eq!(body["password"], "e10adc3949ba59abbe56e057f20f883e");
        assert!(body["captcha"].is_null());
        assert_eq!(body["phoneCountryCode"], "");
    }

    #[test]
    fn escape_matches_dotnet_semantics() {
        assert_eq!(escape_data_string("a+b/c=d e"), "a%2Bb%2Fc%3Dd%20e");
        assert_eq!(escape_data_string("AZaz09-_.~"), "AZaz09-_.~");
        assert_eq!(escape_data_string("中"), "%E4%B8%AD");
    }

    #[test]
    fn exchange_url_is_escaped() {
        assert_eq!(
            build_exchange_url("abc+/="),
            "https://account.seewo.com/seewo-account/api/v1/auth/abc%2B%2F%3D/exchange"
        );
    }

    #[test]
    fn parse_login_success() {
        let body = r#"{"error_code":0,"data":{"token":"tk_abc"}}"#;
        assert_eq!(parse_login_response(body).unwrap(), "tk_abc");
    }

    #[test]
    fn parse_login_falls_back_to_root_token() {
        let body = r#"{"code":0,"token":"root_tk"}"#;
        assert_eq!(parse_login_response(body).unwrap(), "root_tk");
    }

    #[test]
    fn parse_login_business_error() {
        let err = parse_login_response(r#"{"error_code":400,"message":"验证码错误"}"#).unwrap_err();
        assert_eq!(err.kind, SeewoFailureKind::Captcha);
        assert_eq!(err.message, "验证码错误（错误码 400）");

        let err = parse_login_response(r#"{"code":"401","msg":"登录过于频繁"}"#).unwrap_err();
        assert_eq!(err.kind, SeewoFailureKind::Server);
        assert_eq!(err.message, "登录过于频繁（错误码 401）");

        let err = parse_login_response(r#"{"error_code":400}"#).unwrap_err();
        assert_eq!(err.message, "（错误码 400）");
    }

    #[test]
    fn parse_login_missing_token() {
        let err = parse_login_response(r#"{"code":0,"data":{}}"#).unwrap_err();
        assert_eq!(err.kind, SeewoFailureKind::Credential);
        assert_eq!(err.message, "登录接口未返回登录令牌，请检查账号与密码");

        let err = parse_login_response(r#"{"code":0,"message":"账号不存在"}"#).unwrap_err();
        assert_eq!(err.message, "账号不存在");
    }

    #[test]
    fn parse_login_garbage() {
        let err = parse_login_response("<html>502</html>").unwrap_err();
        assert_eq!(err.kind, SeewoFailureKind::Unknown);
        assert_eq!(err.message, "登录接口返回了无法解析的数据");
    }

    #[test]
    fn classify_business_error_keywords() {
        use SeewoFailureKind::*;
        assert_eq!(classify_business_error("请完成图片验证码"), Captcha);
        assert_eq!(classify_business_error("CAPTCHA required"), Captcha);
        assert_eq!(classify_business_error("操作过于频繁"), Server);
        assert_eq!(classify_business_error("请稍后重试"), Server);
        assert_eq!(classify_business_error("Too Many Requests"), Server);
        assert_eq!(classify_business_error("密码错误"), Credential);
        assert_eq!(classify_business_error(""), Credential);
    }

    #[test]
    fn classify_http_statuses() {
        use SeewoFailureKind::*;
        assert_eq!(classify_http_status(401), Credential);
        assert_eq!(classify_http_status(403), Credential);
        assert_eq!(classify_http_status(408), Network);
        assert_eq!(classify_http_status(425), Network);
        assert_eq!(classify_http_status(429), Server);
        assert_eq!(classify_http_status(500), Server);
        assert_eq!(classify_http_status(502), Server);
        assert_eq!(classify_http_status(404), Unknown);
    }

    #[test]
    fn parse_token_exchange_variants() {
        assert_eq!(
            parse_token_exchange(r#"{"code":0,"data":{"token":"new_tk"}}"#).unwrap(),
            "new_tk"
        );
        assert_eq!(
            parse_token_exchange(r#"{"token":"root_new"}"#).unwrap(),
            "root_new"
        );

        let err = parse_token_exchange(r#"{"message":"token 已过期"}"#).unwrap_err();
        assert_eq!(err.kind, SeewoFailureKind::Credential);
        assert_eq!(err.message, "token 已过期");

        let err = parse_token_exchange(r#"{"error_code":401}"#).unwrap_err();
        assert_eq!(err.message, "Token 换发失败");
    }

    #[test]
    fn parse_user_info_camel_case() {
        let data = json!({
            "nickName": "小明",
            "realName": "王小明",
            "username": "wang",
            "phone": "13800000000",
            "photoUrl": "https://e/a.png",
            "unitName": "一中",
            "stageName": "初中",
            "subjectName": "数学",
            "accountId": "acc-9",
            "uid": "u-9",
        });
        let info = parse_user_info(&data);
        assert_eq!(info.nick_name, "小明");
        assert_eq!(info.real_name, "王小明");
        assert_eq!(info.user_name, "wang");
        assert_eq!(info.phone, "13800000000");
        assert_eq!(info.photo_url, "https://e/a.png");
        assert_eq!(info.unit_name, "一中");
        assert_eq!(info.stage_name, "初中");
        assert_eq!(info.subject_name, "数学");
        assert_eq!(info.account_id, "acc-9");
        assert_eq!(info.uid, "u-9");
    }

    #[test]
    fn user_info_deserializes_pascal_case() {
        let info: SeewoUserInfo =
            serde_json::from_str(r#"{"NickName":"N","RealName":"R","AccountId":"A"}"#).unwrap();
        assert_eq!(info.nick_name, "N");
        assert_eq!(info.real_name, "R");
        assert_eq!(info.account_id, "A");
        assert_eq!(info.phone, "");
    }

    #[test]
    fn sanitize_for_log_redacts_sensitive_fields() {
        let raw = r#"{"token":"t1","password":"p1","phone":"13800000000","nickName":"n","Cookie":"c1","accessToken":"a1","nested":{"refresh_token":"r1"}}"#;
        let out = sanitize_json_for_log(raw);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["token"], "***");
        assert_eq!(v["password"], "***");
        assert_eq!(v["phone"], "***");
        assert_eq!(v["Cookie"], "***");
        assert_eq!(v["accessToken"], "***");
        assert_eq!(v["nested"]["refresh_token"], "***");
        assert_eq!(v["nickName"], "n");
        assert_eq!(sanitize_json_for_log("not json"), "<非 JSON 内容>");
    }

    #[test]
    fn read_api_message_prefers_message_then_msg() {
        assert_eq!(read_api_message(&json!({"message": "m"})), Some("m".into()));
        assert_eq!(read_api_message(&json!({"message": "", "msg": "x"})), Some("x".into()));
        assert_eq!(read_api_message(&json!({})), None);
    }

    fn user(account_id: &str, user_name: &str) -> SeewoUserInfo {
        SeewoUserInfo {
            account_id: account_id.to_string(),
            user_name: user_name.to_string(),
            ..Default::default()
        }
    }

    fn outcome(token: &str) -> QrLoginOutcome {
        QrLoginOutcome {
            token: token.to_string(),
            user_info: user("acc-1", "zhangsan"),
        }
    }

    #[test]
    fn session_accept_restore_logout() {
        let mut session = SeewoSession::default();
        assert!(!session.is_logged_in());
        assert!(!session.accept_qr_login(outcome("")));
        assert!(session.accept_qr_login(outcome("qr_tk")));
        assert_eq!(session.token(), Some("qr_tk"));
        assert_eq!(
            session.current_login_result().token.as_deref(),
            Some("qr_tk")
        );

        session.restore_qr_session(Some(""), Some(user("a", "u")));
        assert!(!session.is_logged_in());
        session.restore_qr_session(Some("tk2"), Some(user("a", "u")));
        assert_eq!(session.token(), Some("tk2"));

        session.logout();
        assert!(!session.is_logged_in());
        assert!(session.user_info.is_none());
        assert_eq!(
            session.current_login_result().failure_kind,
            SeewoFailureKind::Credential
        );
    }

    #[test]
    fn session_matches_account_by_account_id_then_user_name() {
        let mut session = SeewoSession {
            token: Some("tk".into()),
            user_info: Some(user("acc-1", "zhangsan")),
        };

        // accountId 都存在：只比 accountId（即使 userName 相同也不匹配）
        assert!(session.is_session_for(Some(&user("acc-1", "other"))));
        assert!(!session.is_session_for(Some(&user("acc-2", "zhangsan"))));
        // 双方 accountId 为空：退回比 userName
        assert!(session.is_session_for(Some(&user("", "zhangsan"))));
        // 任一方 accountId 为空但 userName 非空：按 C# 逻辑仍比 userName
        session.user_info = Some(user("acc-1", "zhangsan"));
        assert!(session.is_session_for(Some(&user("", "zhangsan"))));
        assert!(!session.is_session_for(Some(&user("", "lisi"))));
        // 没有 user_info 不匹配
        assert!(!session.is_session_for(None));
        session.user_info = None;
        assert!(!session.is_session_for(Some(&user("acc-1", "zhangsan"))));
        session.user_info = Some(user("", ""));
        assert!(!session.is_session_for(Some(&user("", ""))));
    }

    #[derive(Debug, Clone)]
    struct TestAccount {
        name: String,
    }

    impl RotatableAccount for TestAccount {
        fn username(&self) -> &str {
            &self.name
        }
    }

    fn accounts(count: usize) -> Vec<TestAccount> {
        (0..count)
            .map(|i| TestAccount {
                name: format!("u{i}"),
            })
            .collect()
    }

    #[test]
    fn group_size_normalization() {
        assert_eq!(normalize_group_size(4), 4);
        assert_eq!(normalize_group_size(6), 6);
        assert_eq!(normalize_group_size(0), 6);
        assert_eq!(normalize_group_size(5), 6);
        assert_eq!(normalize_group_size(-1), 6);
        assert_eq!(rotation_group_count(13, 6), 3);
        assert_eq!(rotation_group_count(12, 6), 2);
        assert_eq!(rotation_group_count(0, 6), 0);
    }

    #[test]
    fn rotation_cycles_groups_within_window() {
        let all = accounts(13);
        let rotation = SeewoUserListRotation::new();

        let first = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(first.group_index, 0);
        assert!(!first.changed);
        assert_eq!(first.accounts.len(), 6);
        assert_eq!(first.accounts[0].name, "u0");

        let second = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(second.group_index, 1);
        assert!(second.changed);
        assert_eq!(second.accounts.len(), 6);
        assert_eq!(second.accounts[0].name, "u6");

        let third = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(third.group_index, 2);
        assert_eq!(third.accounts.len(), 1);
        assert_eq!(third.accounts[0].name, "u12");

        let fourth = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(fourth.group_index, 0);
        assert_eq!(fourth.accounts[0].name, "u0");
        assert_eq!(rotation.current_group_index(), 0);
        assert!(rotation.last_rotation_at().is_some());
    }

    #[test]
    fn rotation_uses_group_size_four() {
        let all = accounts(12);
        let rotation = SeewoUserListRotation::new();
        let first = rotation.select_accounts_for_request(&all, 4);
        assert_eq!(first.accounts.len(), 4);
        let second = rotation.select_accounts_for_request(&all, 4);
        assert_eq!(second.group_index, 1);
        assert_eq!(second.accounts[0].name, "u4");
        let third = rotation.select_accounts_for_request(&all, 4);
        assert_eq!(third.group_index, 2);
        let fourth = rotation.select_accounts_for_request(&all, 4);
        assert_eq!(fourth.group_index, 0);
    }

    #[test]
    fn rotation_does_not_rotate_small_list() {
        let all = accounts(6);
        let rotation = SeewoUserListRotation::new();
        let selection = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(selection.group_index, 0);
        assert!(!selection.changed);
        assert_eq!(selection.accounts.len(), 6);
        let again = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(again.group_index, 0);
        assert!(!again.changed);
    }

    #[test]
    fn rotation_skips_empty_usernames() {
        let mut all = accounts(7);
        all.push(TestAccount { name: "  ".into() });
        all.push(TestAccount { name: String::new() });
        let rotation = SeewoUserListRotation::new();
        let selection = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(selection.accounts.len(), 6);
        assert!(selection.accounts.iter().all(|a| !a.name.trim().is_empty()));
    }

    #[test]
    fn rotation_works_for_config_accounts() {
        let all: Vec<crate::config::Account> = (0..13)
            .map(|i| crate::config::Account {
                id: format!("acc-{i}"),
                name: format!("n{i}"),
                username: format!("u{i}"),
                password: String::new(),
                source: String::new(),
                ..Default::default()
            })
            .collect();
        let rotation = SeewoUserListRotation::new();
        let first = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(first.accounts.len(), 6);
        let second = rotation.select_accounts_for_request(&all, 6);
        assert_eq!(second.accounts[0].username, "u6");
    }

    #[test]
    fn transient_backoff_sequence() {
        assert_eq!(keep_alive_transient_backoff(0), Duration::from_secs(60));
        assert_eq!(keep_alive_transient_backoff(1), Duration::from_secs(60));
        assert_eq!(keep_alive_transient_backoff(2), Duration::from_secs(300));
        assert_eq!(keep_alive_transient_backoff(3), Duration::from_secs(900));
        assert_eq!(keep_alive_transient_backoff(4), Duration::from_secs(1800));
        assert_eq!(keep_alive_transient_backoff(99), Duration::from_secs(1800));
    }

    #[test]
    fn keep_alive_intervals() {
        assert_eq!(keep_alive_interval(true), Duration::from_secs(15 * 60));
        assert_eq!(keep_alive_interval(false), Duration::from_secs(6 * 60 * 60));
    }

    #[test]
    fn keep_alive_state_transitions() {
        let now = Utc::now();
        let mut state = AccountKeepAliveState::default();
        assert_eq!(state.health_state, HealthState::Unknown);

        let delay = state.record_transient_failure(now, "连接被重置");
        assert_eq!(delay, Duration::from_secs(60));
        assert_eq!(state.health_state, HealthState::Warn);
        assert_eq!(state.transient_failure_count, 1);
        assert!(state.health_message.contains("1 分钟"));
        assert!(state.health_message.contains("连接被重置"));
        assert_eq!(
            state.next_retry_at_utc,
            Some(now + chrono::Duration::seconds(60))
        );

        state.record_transient_failure(now, "连接被重置");
        assert_eq!(state.transient_failure_count, 2);
        assert_eq!(
            state.next_retry_at_utc,
            Some(now + chrono::Duration::seconds(300))
        );

        state.record_captcha(now);
        assert_eq!(state.health_state, HealthState::Warn);
        assert!(state.health_message.contains("图片验证码"));
        assert_eq!(
            state.next_retry_at_utc,
            Some(now + chrono::Duration::seconds(2 * 60 * 60))
        );

        state.record_success(now);
        assert_eq!(state.health_state, HealthState::Ok);
        assert_eq!(state.transient_failure_count, 0);
        assert!(state.next_retry_at_utc.is_none());
        assert!(state.health_message.is_empty());
        assert_eq!(state.last_token_exchange_at_utc, Some(now));
    }

    #[test]
    fn credential_failure_warn_then_bad() {
        let now = Utc::now();
        let mut state = AccountKeepAliveState::default();
        state.record_credential_failure(now, "密码错误");
        assert_eq!(state.health_state, HealthState::Warn);
        assert_eq!(state.transient_failure_count, 1);
        assert_eq!(
            state.next_retry_at_utc,
            Some(now + chrono::Duration::minutes(15))
        );
        state.record_credential_failure(now, "密码错误");
        assert_eq!(state.health_state, HealthState::Bad);
    }

    #[test]
    fn refresh_and_skip_policies() {
        let now = Utc::now();
        assert!(should_refresh_now(now, None, Duration::from_secs(60)));
        // 刚刷新过：不刷新；超过间隔：刷新
        assert!(!should_refresh_now(now, Some(now), Duration::from_secs(60)));
        assert!(should_refresh_now(
            now + chrono::Duration::seconds(61),
            Some(now),
            Duration::from_secs(60)
        ));

        assert!(should_skip_due_to_retry(
            now,
            Some(now + chrono::Duration::seconds(1))
        ));
        assert!(!should_skip_due_to_retry(
            now,
            Some(now - chrono::Duration::seconds(1))
        ));
        assert!(!should_skip_due_to_retry(now, None));

        assert!(should_skip_bad_account(
            now,
            HealthState::Bad,
            Some(now),
            false
        ));
        assert!(!should_skip_bad_account(
            now,
            HealthState::Bad,
            Some(now),
            true
        ));
        assert!(!should_skip_bad_account(
            now,
            HealthState::Bad,
            Some(now - chrono::Duration::minutes(16)),
            false
        ));
        assert!(!should_skip_bad_account(
            now,
            HealthState::Ok,
            Some(now),
            false
        ));
    }
}
