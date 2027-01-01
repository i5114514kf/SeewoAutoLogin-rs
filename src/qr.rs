//! 希沃扫码登录客户端，移植自 C# 版 `Core/SeewoQrLoginClient.cs`、
//! `Core/QrLoginOrchestrator`（C# 中的协调流程）。
//!
//! 流程：
//! 1. `QrLoginClient::create_session_async` 取二维码图片 + `qrkey` 会话 Cookie（有效期 120 秒）
//! 2. 轮询 `poll_async(&session, scanned)`：
//!    - 未扫码：`scan/pcCheckQrcode?type=long`
//!    - 已扫码：`scan/confirmStatus?type=long`（返回 WAITING_FOR_CONFIRMATION 后置 scanned）
//! 3. 状态进入 `Completing` 后把临时 token 交给 `check_token_async` 换回账号令牌 + 用户信息
//!
//! `QrLoginCoordinator` 是“手动步进”的状态机：`begin_async` 取码，
//! 之后由调用方按 1 秒节奏调用 `poll_once_async`（对应 C# 协调器的 `Task.Delay(1s)` 循环）。
//! 这样本模块不依赖 tokio::time，也不需要 `async-trait`。
//!
//! 未移植 / 占位：
//! - `Core/QrSessionStore.cs`：会话 token 的 DPAPI 持久化（文件 + entropy）未移植。
//! - C# 客户端的 CookieContainer 由本模块手工解析 `Set-Cookie: qrkey=...` 并回传 Cookie 头替代。
//! - 取消（C# CancellationToken）：调用方可直接在外部 select/drop future；协调器没有取消状态。

use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::{escape_data_string, get_ci, get_json_int, get_json_string, SeewoUserInfo};

/// 扫码服务根地址（注意结尾斜杠，与 C# 拼接方式一致）。
pub const QR_AUTHORITY: &str = "https://id.seewo.com/";
pub const QR_AUTH_APP: &str = "EasiNote5";
pub const QR_AUTH_BRAND: &str = "";
/// 二维码会话有效期（秒）。
pub const QR_SESSION_TTL_SECS: i64 = 120;
pub const MAX_QR_IMAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_QR_JSON_BYTES: usize = 1024 * 1024;
/// C# 协调器的轮询间隔。
pub const QR_POLL_INTERVAL: Duration = Duration::from_secs(1);
const CREATE_TIMEOUT: Duration = Duration::from_secs(31);
const POLL_TIMEOUT: Duration = Duration::from_secs(125);
const CHECK_TOKEN_TIMEOUT: Duration = Duration::from_secs(20);

/// 与 C# `Core/QrLoginModels.cs` 的 `QrLoginState` 对齐。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum QrLoginState {
    #[default]
    Idle,
    CreatingQrCode,
    WaitingForScan,
    WaitingForConfirmation,
    Completing,
    Succeeded,
    Expired,
    Cancelled,
    Denied,
    NetworkError,
    ProtocolError,
}

/// 与 C# `QrLoginStatus` 对齐。`temporary_token` 仅 `Completing` 时有值。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QrLoginStatus {
    pub state: QrLoginState,
    pub temporary_token: Option<String>,
    pub error_message: Option<String>,
}

impl QrLoginStatus {
    pub fn state(state: QrLoginState) -> Self {
        Self {
            state,
            temporary_token: None,
            error_message: None,
        }
    }

    pub fn with_token(state: QrLoginState, token: impl Into<String>) -> Self {
        Self {
            state,
            temporary_token: Some(token.into()),
            error_message: None,
        }
    }

    pub fn error(state: QrLoginState, message: impl Into<String>) -> Self {
        Self {
            state,
            temporary_token: None,
            error_message: Some(message.into()),
        }
    }
}

/// 一次二维码会话：图片字节 + 会话 Cookie + 过期时间。
#[derive(Debug, Clone)]
pub struct QrLoginSession {
    pub image_bytes: Vec<u8>,
    pub session_key: String,
    pub expires_at: DateTime<Utc>,
}

/// 扫码完成后的结果：账号令牌 + 用户信息。与 `auth::SeewoSession::accept_qr_login` 对接。
#[derive(Debug, Clone)]
pub struct QrLoginOutcome {
    pub token: String,
    pub user_info: SeewoUserInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrErrorKind {
    Network,
    Timeout,
    Cancelled,
    /// 协议/数据异常（对应 C# `InvalidDataException`）。
    Protocol,
    /// 服务端明确判定凭据无效。
    Credential,
}

#[derive(Debug, Clone)]
pub struct QrError {
    pub kind: QrErrorKind,
    pub message: String,
}

impl QrError {
    pub fn new(kind: QrErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn network(message: impl Into<String>) -> Self {
        Self::new(QrErrorKind::Network, message)
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(QrErrorKind::Protocol, message)
    }
}

// ===========================================================================
// 纯逻辑：URL 构造 / Cookie 解析 / 响应解析
// ===========================================================================

/// 创建二维码会话的 GET URL：`scan/qrcode?oriSys=EasiNote5&brand=&t={unix ms}`。
pub fn build_create_session_url(now_millis: i64) -> String {
    format!(
        "{QR_AUTHORITY}scan/qrcode?oriSys={}&brand={}&t={now_millis}",
        escape_data_string(QR_AUTH_APP),
        escape_data_string(QR_AUTH_BRAND)
    )
}

/// 从 `Set-Cookie` 头值里取 `qrkey`（不区分大小写，去引号；只取分号前第一段）。
pub fn parse_qrkey_cookie(set_cookie: &str) -> Option<String> {
    let first = set_cookie.split(';').next()?.trim();
    let (name, value) = first.split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("qrkey") {
        return None;
    }
    let value = value.trim().trim_matches('"');
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// 解析轮询响应。
///
/// C# 规则（`scanned` 表示是否已经扫过码）：
/// - 取 `data` 对象（存在时）否则根对象作为 payload；`statusCode` 可为数字或数字字符串
/// - 未扫码：200=等待扫码，201=等待确认，202=完成中（带 token），300=已过期，40322=已拒绝
/// - 已扫码：200=完成中（带 token），300=等待确认，501=已过期，40322=已拒绝
/// - 其余状态一律 `ProtocolError`，`error_message` 取 payload 的 message
pub fn parse_poll_body(root: &Value, scanned: bool) -> QrLoginStatus {
    let payload = get_ci(root, "data")
        .filter(|d| d.is_object())
        .unwrap_or(root);
    let code = get_json_int(payload, "statusCode");
    let message = get_json_string(payload, "message")
        .or_else(|| get_json_string(payload, "msg"));
    let token = get_json_string(payload, "token").filter(|t| !t.is_empty());

    let protocol_error = |default_message: &str| {
        QrLoginStatus::error(
            QrLoginState::ProtocolError,
            message.clone().unwrap_or_else(|| default_message.to_string()),
        )
    };
    let completing = || match &token {
        Some(t) => QrLoginStatus::with_token(QrLoginState::Completing, t.clone()),
        None => QrLoginStatus::state(QrLoginState::Completing),
    };

    match (scanned, code) {
        (false, Some(200)) => QrLoginStatus::state(QrLoginState::WaitingForScan),
        (false, Some(201)) => QrLoginStatus::state(QrLoginState::WaitingForConfirmation),
        (false, Some(202)) => completing(),
        (false, Some(300)) => QrLoginStatus::state(QrLoginState::Expired),
        (false, Some(40322)) => QrLoginStatus::state(QrLoginState::Denied),
        (true, Some(200)) => completing(),
        (true, Some(300)) => QrLoginStatus::state(QrLoginState::WaitingForConfirmation),
        (true, Some(501)) => QrLoginStatus::state(QrLoginState::Expired),
        (true, Some(40322)) => QrLoginStatus::state(QrLoginState::Denied),
        _ => protocol_error("二维码状态异常。"),
    }
}

/// `checkToken` 响应里的用户对象 -> `SeewoUserInfo`。
/// C# 映射：AccountId = Uid = resourceid；UserName = userName；NickName = RealName = cnName；
/// PhotoUrl = photoUrl；Phone = phone。
pub fn parse_qr_user_info(user: &Value) -> SeewoUserInfo {
    let s = |key: &str| get_json_string(user, key).unwrap_or_default();
    let resource_id = s("resourceid");
    let cn_name = s("cnName");
    SeewoUserInfo {
        nick_name: cn_name.clone(),
        real_name: cn_name,
        user_name: s("userName"),
        phone: s("phone"),
        photo_url: s("photoUrl"),
        unit_name: s("unitName"),
        stage_name: s("stageName"),
        subject_name: s("subjectName"),
        account_id: resource_id.clone(),
        uid: resource_id,
    }
}

/// 解析 `auth/checkToken` 响应：`statusCode == 200`，取 `tokenId` 与用户信息。
pub fn parse_check_token_response(root: &Value) -> Result<QrLoginOutcome, QrError> {
    let payload = get_ci(root, "data")
        .filter(|d| d.is_object())
        .unwrap_or(root);
    let code = get_json_int(payload, "statusCode");
    if code != Some(200) {
        let message = get_json_string(payload, "message")
            .or_else(|| get_json_string(payload, "msg"))
            .unwrap_or_else(|| "希沃账号校验失败。".to_string());
        return Err(QrError::new(QrErrorKind::Credential, message));
    }

    let find_user = |value: &Value| -> Option<SeewoUserInfo> {
        let candidate = ["userInfo", "UserInfo"]
            .iter()
            .find_map(|key| get_ci(value, key))
            .filter(|v| v.is_object())?;
        Some(parse_qr_user_info(candidate))
    };
    let user_info = find_user(payload)
        .or_else(|| find_user(root))
        .ok_or_else(|| QrError::protocol("登录响应缺少用户信息。"))?;

    let token = get_json_string(payload, "tokenId")
        .filter(|t| !t.is_empty())
        .or_else(|| get_json_string(root, "tokenId").filter(|t| !t.is_empty()))
        .ok_or_else(|| QrError::protocol("登录响应缺少账号令牌。"))?;

    Ok(QrLoginOutcome { token, user_info })
}

fn map_transport_error(err: reqwest::Error, timeout_message: &str) -> QrError {
    if err.is_timeout() {
        QrError::new(QrErrorKind::Timeout, timeout_message)
    } else {
        QrError::new(
            QrErrorKind::Network,
            format!("网络请求失败：{err}"),
        )
    }
}

async fn read_body_limited(
    mut response: reqwest::Response,
    limit: usize,
    too_large_message: &str,
) -> Result<Vec<u8>, QrError> {
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len() + chunk.len() > limit {
                    return Err(QrError::protocol(too_large_message));
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => return Err(map_transport_error(err, "读取响应超时")),
        }
    }
    Ok(bytes)
}

async fn read_text_limited(response: reqwest::Response, limit: usize) -> Result<String, QrError> {
    let bytes = read_body_limited(response, limit, "二维码服务响应过大。").await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// ===========================================================================
// 客户端
// ===========================================================================

/// 扫码登录 HTTP 客户端。对应 C# `SeewoQrLoginClient`。
#[derive(Debug, Clone)]
pub struct QrLoginClient {
    client: reqwest::Client,
}

impl Default for QrLoginClient {
    fn default() -> Self {
        Self::new()
    }
}

impl QrLoginClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    /// 获取二维码图片与 `qrkey` 会话。超时 31 秒，不跟随重定向（与 C# 一致）。
    pub async fn create_session_async(&self) -> Result<QrLoginSession, QrError> {
        let url = build_create_session_url(Utc::now().timestamp_millis());
        let response = self
            .client
            .get(&url)
            .header(
                reqwest::header::COOKIE,
                format!("x-auth-app={QR_AUTH_APP}; x-auth-brand={QR_AUTH_BRAND}"),
            )
            .timeout(CREATE_TIMEOUT)
            .send()
            .await
            .map_err(|e| map_transport_error(e, "二维码请求超时"))?;

        if !response.status().is_success() {
            return Err(QrError::network(format!(
                "HTTP {}",
                response.status().as_u16()
            )));
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !content_type.starts_with("image/") {
            return Err(QrError::protocol("二维码服务未返回图片。"));
        }

        let mut session_key = None;
        for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
            if let Ok(text) = value.to_str() {
                if let Some(key) = parse_qrkey_cookie(text) {
                    session_key = Some(key);
                    break;
                }
            }
        }
        let session_key = session_key
            .ok_or_else(|| QrError::protocol("二维码服务未返回会话标识。"))?;

        let image_bytes =
            read_body_limited(response, MAX_QR_IMAGE_BYTES, "二维码图片过大。").await?;
        if image_bytes.len() < 8 {
            return Err(QrError::protocol("二维码图片无效。"));
        }

        Ok(QrLoginSession {
            image_bytes,
            session_key,
            expires_at: Utc::now() + ChronoDuration::seconds(QR_SESSION_TTL_SECS),
        })
    }

    /// 轮询一次扫码状态。超时 125 秒（长轮询）。网络层失败返回 `NetworkError` 状态。
    pub async fn poll_async(&self, session: &QrLoginSession, scanned: bool) -> QrLoginStatus {
        let path = if scanned {
            "scan/confirmStatus?type=long"
        } else {
            "scan/pcCheckQrcode?type=long"
        };
        let url = format!("{QR_AUTHORITY}{path}");
        let cookie = format!(
            "x-auth-app={QR_AUTH_APP}; x-auth-brand={QR_AUTH_BRAND}; qrkey={}",
            session.session_key
        );

        let response = match self
            .client
            .get(&url)
            .header(reqwest::header::COOKIE, cookie)
            .timeout(POLL_TIMEOUT)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if e.is_timeout() {
                    return QrLoginStatus::error(
                        QrLoginState::NetworkError,
                        "扫码超时，请重试",
                    );
                }
                return QrLoginStatus::error(
                    QrLoginState::NetworkError,
                    format!("网络请求失败：{e}"),
                );
            }
        };

        if !response.status().is_success() {
            return QrLoginStatus::error(
                QrLoginState::NetworkError,
                format!("HTTP {}", response.status().as_u16()),
            );
        }

        let text = match read_text_limited(response, MAX_QR_JSON_BYTES).await {
            Ok(t) => t,
            Err(err) => {
                return match err.kind {
                    QrErrorKind::Timeout => {
                        QrLoginStatus::error(QrLoginState::NetworkError, "扫码超时，请重试")
                    }
                    QrErrorKind::Network => {
                        QrLoginStatus::error(QrLoginState::NetworkError, err.message)
                    }
                    _ => QrLoginStatus::error(QrLoginState::ProtocolError, err.message),
                };
            }
        };

        let root: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                return QrLoginStatus::error(
                    QrLoginState::ProtocolError,
                    "二维码服务返回了无法解析的数据",
                )
            }
        };
        parse_poll_body(&root, scanned)
    }

    /// 用临时 token（或已有 token）调用 `auth/checkToken`：校验并换回账号令牌 + 用户信息。
    pub async fn check_token_async(&self, token: &str) -> Result<QrLoginOutcome, QrError> {
        if token.is_empty() {
            return Err(QrError::protocol("登录响应缺少临时凭据。"));
        }

        let url = format!("{QR_AUTHORITY}auth/checkToken");
        let body = serde_json::json!({ "token": token });
        let response = self
            .client
            .post(&url)
            .header(
                reqwest::header::COOKIE,
                format!("x-auth-app={QR_AUTH_APP}; x-auth-brand={QR_AUTH_BRAND}"),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json; charset=utf-8")
            .json(&body)
            .timeout(CHECK_TOKEN_TIMEOUT)
            .send()
            .await
            .map_err(|e| map_transport_error(e, "请求超时"))?;

        if !response.status().is_success() {
            return Err(QrError::network(format!(
                "HTTP {}",
                response.status().as_u16()
            )));
        }

        let text = read_text_limited(response, MAX_QR_JSON_BYTES).await?;
        let root: Value = serde_json::from_str(&text)
            .map_err(|_| QrError::protocol("账号校验响应无法解析。"))?;
        parse_check_token_response(&root)
    }
}

// ===========================================================================
// 扫码流程状态机（对应 C# QrLoginCoordinator）
// ===========================================================================

/// `poll_once_async` 的返回值。
#[derive(Debug, Clone)]
pub enum QrPollStep {
    /// 仍在等待扫码/确认（状态已更新）。
    Waiting(QrLoginStatus),
    /// 登录完成。
    Succeeded(QrLoginOutcome),
    /// 终止：过期 / 拒绝 / 网络错误 / 协议错误（状态已更新）。
    Failed(QrLoginStatus),
}

fn status_from_error(err: &QrError) -> QrLoginStatus {
    match err.kind {
        QrErrorKind::Network | QrErrorKind::Timeout | QrErrorKind::Cancelled => {
            QrLoginStatus::error(QrLoginState::NetworkError, err.message.clone())
        }
        QrErrorKind::Protocol | QrErrorKind::Credential => {
            QrLoginStatus::error(QrLoginState::ProtocolError, err.message.clone())
        }
    }
}

#[derive(Debug, Default)]
struct CoordinatorState {
    status: QrLoginStatus,
    session: Option<QrLoginSession>,
    scanned: bool,
}

/// 扫码流程协调器（手动步进）。
///
/// 典型驱动（接入层，如 tokio 运行时里）：
/// ```ignore
/// let status = coord.begin_async().await;
/// if status.state == QrLoginState::WaitingForScan {
///     loop {
///         match coord.poll_once_async().await {
///             QrPollStep::Waiting(_) => tokio::time::sleep(qr::QR_POLL_INTERVAL).await,
///             QrPollStep::Succeeded(outcome) => { auth.session_mut().accept_qr_login(outcome); break; }
///             QrPollStep::Failed(_) => break,
///         }
///     }
/// }
/// ```
#[derive(Debug)]
pub struct QrLoginCoordinator {
    client: QrLoginClient,
    state: Mutex<CoordinatorState>,
}

impl Default for QrLoginCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl QrLoginCoordinator {
    pub fn new() -> Self {
        Self {
            client: QrLoginClient::new(),
            state: Mutex::new(CoordinatorState::default()),
        }
    }

    pub fn current_status(&self) -> QrLoginStatus {
        self.lock().status.clone()
    }

    pub fn current_session(&self) -> Option<QrLoginSession> {
        self.lock().session.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CoordinatorState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, status: QrLoginStatus, scanned: Option<bool>) {
        let mut st = self.lock();
        if let Some(flag) = scanned {
            st.scanned = flag;
        }
        st.status = status;
    }

    fn finish_terminal(&self, status: QrLoginStatus) -> QrPollStep {
        let mut st = self.lock();
        st.session = None;
        st.status = status.clone();
        QrPollStep::Failed(status)
    }

    /// 开始一轮扫码：发布 `CreatingQrCode`，请求二维码，成功后发布 `WaitingForScan`。
    /// 失败时发布 `NetworkError` / `ProtocolError`。
    pub async fn begin_async(&self) -> QrLoginStatus {
        {
            let mut st = self.lock();
            st.session = None;
            st.scanned = false;
            st.status = QrLoginStatus::state(QrLoginState::CreatingQrCode);
        }

        let created = self.client.create_session_async().await;
        let mut st = self.lock();
        match created {
            Ok(session) => {
                st.session = Some(session);
                st.scanned = false;
                st.status = QrLoginStatus::state(QrLoginState::WaitingForScan);
            }
            Err(err) => {
                st.status = status_from_error(&err);
            }
        }
        st.status.clone()
    }

    /// 轮询一次。状态机与 C# 协调器一致：
    /// - `WaitingForScan` / `WaitingForConfirmation`：继续等待（后者会把 scanned 置 true）
    /// - `Completing`：用响应里的临时 token 调 `checkToken`，成功 -> `Succeeded`
    /// - `Expired` / `Denied` / `NetworkError` / `ProtocolError`：终止
    /// - 会话过期（本地 120 秒）：发布 `Expired` 并终止
    pub async fn poll_once_async(&self) -> QrPollStep {
        let (session, scanned) = {
            let st = self.lock();
            (st.session.clone(), st.scanned)
        };
        let Some(session) = session else {
            return self.finish_terminal(QrLoginStatus::error(
                QrLoginState::ProtocolError,
                "尚未开始扫码登录。",
            ));
        };

        if Utc::now() >= session.expires_at {
            return self.finish_terminal(QrLoginStatus::state(QrLoginState::Expired));
        }

        let status = self.client.poll_async(&session, scanned).await;

        match status.state {
            QrLoginState::WaitingForScan => {
                if Utc::now() >= session.expires_at {
                    return self.finish_terminal(QrLoginStatus::state(QrLoginState::Expired));
                }
                self.publish(status.clone(), None);
                QrPollStep::Waiting(status)
            }
            QrLoginState::WaitingForConfirmation => {
                self.publish(status.clone(), Some(true));
                if Utc::now() >= session.expires_at {
                    return self.finish_terminal(QrLoginStatus::state(QrLoginState::Expired));
                }
                QrPollStep::Waiting(status)
            }
            QrLoginState::Completing => {
                self.publish(status.clone(), None);
                let temp_token = status.temporary_token.clone().unwrap_or_default();
                match self.client.check_token_async(&temp_token).await {
                    Ok(outcome) => {
                        let mut st = self.lock();
                        st.session = None;
                        st.status = QrLoginStatus::state(QrLoginState::Succeeded);
                        QrPollStep::Succeeded(outcome)
                    }
                    Err(err) => {
                        let terminal = status_from_error(&err);
                        let mut st = self.lock();
                        st.session = None;
                        st.status = terminal.clone();
                        QrPollStep::Failed(terminal)
                    }
                }
            }
            _ => self.finish_terminal(status),
        }
    }
}

// ===========================================================================
// 测试（纯逻辑，不访问网络）
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_session_url_shape() {
        assert_eq!(
            build_create_session_url(1700000000000),
            "https://id.seewo.com/scan/qrcode?oriSys=EasiNote5&brand=&t=1700000000000"
        );
    }

    #[test]
    fn qrkey_cookie_parsing() {
        assert_eq!(
            parse_qrkey_cookie("qrkey=abc123; Path=/; HttpOnly"),
            Some("abc123".to_string())
        );
        assert_eq!(
            parse_qrkey_cookie("QRKEY=\"q1\"; Path=/"),
            Some("q1".to_string())
        );
        assert_eq!(parse_qrkey_cookie("qrkey=; Path=/"), None);
        assert_eq!(parse_qrkey_cookie("x-auth-app=EasiNote5; qrkey=z"), None);
        assert_eq!(parse_qrkey_cookie("garbage"), None);
    }

    #[test]
    fn poll_unscanned_mapping() {
        assert_eq!(
            parse_poll_body(&json!({"statusCode": 200}), false).state,
            QrLoginState::WaitingForScan
        );
        assert_eq!(
            parse_poll_body(&json!({"statusCode": 201}), false).state,
            QrLoginState::WaitingForConfirmation
        );

        let completing = parse_poll_body(&json!({"statusCode": 202, "token": "tmp"}), false);
        assert_eq!(completing.state, QrLoginState::Completing);
        assert_eq!(completing.temporary_token.as_deref(), Some("tmp"));

        let wrapped = parse_poll_body(
            &json!({"data": {"statusCode": "202", "token": "tmp2"}}),
            false,
        );
        assert_eq!(wrapped.state, QrLoginState::Completing);
        assert_eq!(wrapped.temporary_token.as_deref(), Some("tmp2"));

        assert_eq!(
            parse_poll_body(&json!({"statusCode": 300}), false).state,
            QrLoginState::Expired
        );
        assert_eq!(
            parse_poll_body(&json!({"statusCode": 40322}), false).state,
            QrLoginState::Denied
        );

        let other = parse_poll_body(&json!({"statusCode": 500, "message": "boom"}), false);
        assert_eq!(other.state, QrLoginState::ProtocolError);
        assert_eq!(other.error_message.as_deref(), Some("boom"));

        let missing = parse_poll_body(&json!({}), false);
        assert_eq!(missing.state, QrLoginState::ProtocolError);
    }

    #[test]
    fn poll_scanned_mapping() {
        let completing = parse_poll_body(&json!({"statusCode": 200, "token": "t"}), true);
        assert_eq!(completing.state, QrLoginState::Completing);
        assert_eq!(completing.temporary_token.as_deref(), Some("t"));

        assert_eq!(
            parse_poll_body(&json!({"statusCode": 300}), true).state,
            QrLoginState::WaitingForConfirmation
        );
        assert_eq!(
            parse_poll_body(&json!({"statusCode": 501}), true).state,
            QrLoginState::Expired
        );
        assert_eq!(
            parse_poll_body(&json!({"statusCode": 40322}), true).state,
            QrLoginState::Denied
        );

        let other = parse_poll_body(&json!({"statusCode": 418, "message": "x"}), true);
        assert_eq!(other.state, QrLoginState::ProtocolError);
        assert_eq!(other.error_message.as_deref(), Some("x"));
    }

    #[test]
    fn check_token_success_root_level() {
        let root = json!({
            "statusCode": "200",
            "tokenId": "tk_1",
            "userInfo": {
                "resourceid": "u_1",
                "cnName": "张三",
                "userName": "zhangsan",
                "phone": "13800000000",
                "photoUrl": "https://e/a.png"
            }
        });
        let outcome = parse_check_token_response(&root).unwrap();
        assert_eq!(outcome.token, "tk_1");
        assert_eq!(outcome.user_info.account_id, "u_1");
        assert_eq!(outcome.user_info.uid, "u_1");
        assert_eq!(outcome.user_info.nick_name, "张三");
        assert_eq!(outcome.user_info.real_name, "张三");
        assert_eq!(outcome.user_info.user_name, "zhangsan");
        assert_eq!(outcome.user_info.phone, "13800000000");
        assert_eq!(outcome.user_info.photo_url, "https://e/a.png");
    }

    #[test]
    fn check_token_success_under_data_and_pascal_case() {
        let root = json!({
            "data": {
                "statusCode": 200,
                "tokenId": "tk_2",
                "UserInfo": {
                    "ResourceId": "u_2",
                    "cnName": "李四",
                    "userName": "lisi"
                }
            }
        });
        let outcome = parse_check_token_response(&root).unwrap();
        assert_eq!(outcome.token, "tk_2");
        assert_eq!(outcome.user_info.account_id, "u_2");
        assert_eq!(outcome.user_info.nick_name, "李四");
        assert_eq!(outcome.user_info.user_name, "lisi");
    }

    #[test]
    fn check_token_failures() {
        let invalid = parse_check_token_response(&json!({
            "statusCode": 401,
            "message": "token 已失效"
        }))
        .unwrap_err();
        assert_eq!(invalid.kind, QrErrorKind::Credential);
        assert_eq!(invalid.message, "token 已失效");

        let no_user = parse_check_token_response(&json!({
            "statusCode": 200,
            "tokenId": "tk"
        }))
        .unwrap_err();
        assert_eq!(no_user.kind, QrErrorKind::Protocol);
        assert_eq!(no_user.message, "登录响应缺少用户信息。");

        let no_token = parse_check_token_response(&json!({
            "statusCode": 200,
            "userInfo": {"resourceid": "u_1", "cnName": "张三", "userName": "zhangsan"}
        }))
        .unwrap_err();
        assert_eq!(no_token.kind, QrErrorKind::Protocol);
        assert_eq!(no_token.message, "登录响应缺少账号令牌。");
    }

    #[test]
    fn error_status_mapping() {
        assert_eq!(
            status_from_error(&QrError::new(QrErrorKind::Network, "x")).state,
            QrLoginState::NetworkError
        );
        assert_eq!(
            status_from_error(&QrError::new(QrErrorKind::Timeout, "x")).state,
            QrLoginState::NetworkError
        );
        assert_eq!(
            status_from_error(&QrError::new(QrErrorKind::Protocol, "x")).state,
            QrLoginState::ProtocolError
        );
        assert_eq!(
            status_from_error(&QrError::new(QrErrorKind::Credential, "x")).state,
            QrLoginState::ProtocolError
        );
    }

    #[test]
    fn status_helpers() {
        let mut status = QrLoginStatus::default();
        assert_eq!(status.state, QrLoginState::Idle);
        status = QrLoginStatus::with_token(QrLoginState::Completing, "t");
        assert_eq!(status.temporary_token.as_deref(), Some("t"));
        assert!(status.error_message.is_none());
        status = QrLoginStatus::error(QrLoginState::Denied, "nope");
        assert_eq!(status.error_message.as_deref(), Some("nope"));
        assert!(status.temporary_token.is_none());
    }

    #[test]
    fn login_state_serializes_camel_case() {
        assert_eq!(
            serde_json::to_string(&QrLoginState::WaitingForConfirmation).unwrap(),
            "\"waitingForConfirmation\""
        );
    }
}
