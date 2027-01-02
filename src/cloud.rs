//! 云端账号池客户端。
//!
//! 对接 `worker/worker.js` 提供的 `GET /api/pool`：
//!
//! ```json
//! {
//!   "version": 1,
//!   "updated_at": "2026-01-02T00:00:00Z",
//!   "accounts": [{ "name": "高一(3)班", "username": "13800000000", "password": "..." }]
//! }
//! ```
//!
//! 约定：
//! - 解析阶段完成校验（username trim 后非空、password 非空）与按 username（trim 后）去重，
//!   重复项保留第一次出现的那条；`accounts` 字段缺失视为非法（避免把错误响应当成空池）。
//! - 合并进本地账号时本地优先：本地已存在同名账号（trim 后比较）则跳过云端条目，
//!   不覆盖本地密码；新账号追加并标记 `source = "cloud"`。
//! - 拉取成功写缓存 `%LOCALAPPDATA%\SeewoAutoLogin\rs\cloud-cache.json`（见 [`config::data_dir`]）；
//!   拉取失败时自动回退到该缓存（若存在且合法）。
//!
//! 线程模型：网络请求是 reqwest 异步实现，需在 tokio 运行时内执行。
//! Slint 的 UI 线程不是 tokio 运行时，请用 [`spawn_sync`]（后台线程 + channel）
//! 或 [`sync_pool_blocking`]（仅限非 UI 线程）避免阻塞界面。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{self, Account};
use crate::logger;

/// 缓存文件名（位于 [`config::data_dir`] 下）。
pub const CACHE_FILE_NAME: &str = "cloud-cache.json";
/// 云端账号池 JSON 的默认 `version`。
pub const POOL_VERSION: u32 = 1;
/// 单次请求总超时（连接 + 读取响应体），单位秒。
pub const REQUEST_TIMEOUT_SECS: u64 = 10;
/// 来源标记：手动添加的本地账号。
pub const SOURCE_LOCAL: &str = "local";
/// 来源标记：云端账号池拉取。
pub const SOURCE_CLOUD: &str = "cloud";
/// 响应体大小上限，防止异常站点返回超大内容。
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn default_pool_version() -> u32 {
    POOL_VERSION
}

/// 默认云端账号池地址（自定义域名，写死为默认值；界面上不再提供修改入口）。
pub const DEFAULT_POOL_URL: &str = "https://seewo.510902.xyz/api/pool";
/// 默认管理令牌（界面不再提供令牌输入框，上传时默认使用它）。
pub const DEFAULT_ADMIN_TOKEN: &str = "c9b3084dcbaf7c40d05986b9fa606584";

/// 云端账号池配置，持久化在 config.json 的 `cloud` 字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudConfig {
    /// 账号池地址。可填完整 `/api/pool` 地址、Worker 站点根地址或裸域名，
    /// 拉取时统一经 [`normalize_url`] 规范化。
    pub url: String,
    /// 启动时是否自动同步。
    pub auto_sync: bool,
    /// 上次成功同步的本地时间（RFC 3339），由 [`CloudConfig::stamp_last_sync`] 写入。
    pub last_sync: Option<String>,
    /// 上传账号池用的管理令牌（Worker 端配置了 ADMIN_TOKEN 时必填，作为 X-Admin-Token 头发送）。
    pub admin_token: String,
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_POOL_URL.to_string(),
            auto_sync: false,
            last_sync: None,
            admin_token: DEFAULT_ADMIN_TOKEN.to_string(),
        }
    }
}

impl CloudConfig {
    /// 是否已配置地址。
    pub fn is_configured(&self) -> bool {
        !self.url.trim().is_empty()
    }

    /// 规范化后的拉取地址（空串表示未配置）。
    pub fn endpoint(&self) -> String {
        normalize_url(&self.url)
    }

    /// 记录一次成功同步的本地时间。
    pub fn stamp_last_sync(&mut self) {
        self.last_sync = Some(chrono::Local::now().to_rfc3339());
    }
}

/// 云端账号池。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudPool {
    #[serde(default = "default_pool_version")]
    pub version: u32,
    /// Worker 在池为空时返回 `null`，因此是 `Option`。
    #[serde(default)]
    pub updated_at: Option<String>,
    /// 必须存在：`{ "error": "..." }` 之类的错误响应不能解析成空池。
    pub accounts: Vec<CloudAccount>,
}

/// 云端池里的单个账号。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CloudAccount {
    /// 显示名，缺省为空串。
    pub name: String,
    /// 用户备注，缺省为空串（云端同步后优先作为显示名）。
    pub remark: String,
    pub username: String,
    pub password: String,
}

impl CloudPool {
    /// 从 JSON 解析账号池，并完成校验与去重。
    pub fn parse(json: &str) -> Result<Self, String> {
        let pool: CloudPool =
            serde_json::from_str(json).map_err(|e| format!("云端账号池 JSON 解析失败：{e}"))?;
        pool.validated()
    }

    /// 校验 username / password 非空，并按 trim 后的 username 去重（保留首次出现）。
    /// 任一条目不合法即整体失败，与 Worker 端 `sanitize` 的严格程度一致。
    pub fn validated(mut self) -> Result<Self, String> {
        let mut seen: HashSet<String> = HashSet::with_capacity(self.accounts.len());
        let mut accounts = Vec::with_capacity(self.accounts.len());

        for (i, mut acc) in self.accounts.into_iter().enumerate() {
            acc.username = acc.username.trim().to_string();
            if acc.username.is_empty() {
                return Err(format!("云端账号池第 {} 个账号的 username 为空", i + 1));
            }
            if acc.password.is_empty() {
                return Err(format!(
                    "云端账号池第 {} 个账号（{}）的 password 为空",
                    i + 1,
                    acc.username
                ));
            }
            if seen.insert(acc.username.clone()) {
                accounts.push(acc);
            }
        }

        self.accounts = accounts;
        Ok(self)
    }
}

/// 解析并校验账号池 JSON（[`CloudPool::parse`] 的自由函数形式）。
pub fn parse_pool(json: &str) -> Result<CloudPool, String> {
    CloudPool::parse(json)
}

/// 规范化用户填写的账号池地址：
/// - 去掉首尾空白；
/// - 未写协议时补 `https://`；
/// - 去掉末尾多余的 `/`；
/// - 只填站点根地址（或裸域名）时补 `/api/pool`；已带路径的保持原样。
pub fn normalize_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }

    let mut s = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };

    let has_query_or_fragment = s.contains('?') || s.contains('#');
    if !has_query_or_fragment {
        let trimmed_len = s.trim_end_matches('/').len();
        s.truncate(trimmed_len);
    }
    if has_query_or_fragment {
        return s;
    }

    let Some(scheme_end) = s.find("://") else {
        return s;
    };
    let rest = &s[scheme_end + 3..];
    let has_path = rest.contains('/');
    if !has_path {
        s.push_str("/api/pool");
    }
    s
}

/// 合并结果统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// 新增的云端账号数。
    pub added: usize,
    /// 因本地已存在同名账号而跳过的数量。
    pub skipped_existing: usize,
    /// 因 username / password 为空而跳过的数量（防御未校验的池）。
    pub skipped_invalid: usize,
}

/// 把云端账号合并进本地账号列表。
///
/// - 按 trim 后的 username 去重，本地优先（本地同名条目原样保留，不覆盖密码）；
/// - 新账号 append，`source = SOURCE_CLOUD`（`"cloud"`），id 形如 `cloud-<毫秒>-<序号>`；
/// - 云端 `name` 为空时回退为 username；
/// - 同一次合并内出现重复 username 时只追加第一条，其余计入 `skipped_existing`。
pub fn merge_accounts(local: &mut Vec<Account>, pool: &CloudPool) -> MergeReport {
    let mut report = MergeReport::default();
    if pool.accounts.is_empty() {
        return report;
    }

    let mut existing: HashSet<String> = local
        .iter()
        .map(|a| a.username.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();

    let base_ms = chrono::Utc::now().timestamp_millis();
    let mut seq: u32 = 0;

    for cloud in &pool.accounts {
        let username = cloud.username.trim();
        if username.is_empty() || cloud.password.is_empty() {
            report.skipped_invalid += 1;
            continue;
        }
        if !existing.insert(username.to_string()) {
            report.skipped_existing += 1;
            continue;
        }

        // 生成不与现有 id 冲突的稳定前缀 id
        let id = loop {
            let candidate = format!("cloud-{base_ms}-{seq}");
            seq += 1;
            if !local.iter().any(|a| a.id == candidate) {
                break candidate;
            }
        };

        let remark = if !cloud.remark.trim().is_empty() {
            cloud.remark.trim().to_string()
        } else if !cloud.name.trim().is_empty() {
            cloud.name.trim().to_string()
        } else {
            username.to_string()
        };
        let name = if cloud.name.trim().is_empty() {
            remark.clone()
        } else {
            cloud.name.trim().to_string()
        };

        local.push(Account {
            id,
            name,
            remark,
            username: username.to_string(),
            password: cloud.password.clone(),
            source: SOURCE_CLOUD.to_string(),
            ..Default::default()
        });
        report.added += 1;
    }

    report
}

/// 默认数据目录下的缓存文件路径。
pub fn cache_path() -> PathBuf {
    cache_path_in(&config::data_dir())
}

/// 指定目录下的缓存文件路径。
pub fn cache_path_in(dir: &Path) -> PathBuf {
    dir.join(CACHE_FILE_NAME)
}

/// 把账号池写入默认数据目录的缓存（原子写入）。
pub fn save_cache(pool: &CloudPool) -> Result<(), String> {
    save_cache_to(&config::data_dir(), pool)
}

/// 把账号池写入指定目录的 `cloud-cache.json`（先写临时文件再 rename，原子替换）。
pub fn save_cache_to(dir: &Path, pool: &CloudPool) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建云端缓存目录失败：{e}"))?;

    let json = serde_json::to_string_pretty(pool).map_err(|e| format!("云端缓存序列化失败：{e}"))?;
    let path = cache_path_in(dir);
    let tmp = dir.join(format!("{CACHE_FILE_NAME}.tmp"));

    fs::write(&tmp, json).map_err(|e| format!("云端缓存临时文件写入失败：{e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("云端缓存写入失败：{e}"));
    }
    Ok(())
}

/// 读取默认数据目录的缓存。
pub fn read_cache() -> Result<CloudPool, String> {
    read_cache_from(&config::data_dir())
}

/// 读取指定目录的缓存；缓存缺失、损坏或不合法均返回 `Err`。
pub fn read_cache_from(dir: &Path) -> Result<CloudPool, String> {
    let path = cache_path_in(dir);
    let text = fs::read_to_string(&path).map_err(|e| format!("读取云端缓存失败：{e}"))?;
    CloudPool::parse(&text).map_err(|e| format!("云端缓存已损坏：{e}"))
}

/// HTTP GET 拉取账号池（reqwest 异步，总超时 10 秒）。
pub async fn fetch_pool(url: &str) -> Result<CloudPool, String> {
    let endpoint = normalize_url(url);
    if endpoint.is_empty() {
        return Err("未配置云端账号池地址".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .user_agent(concat!("SeewoAutoLogin/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败：{e}"))?;

    let resp = client
        .get(&endpoint)
        .send()
        .await
        .map_err(|e| format!("请求云端账号池失败：{e}"))?;

    let status = resp.status();
    if !status.is_success() {
        let reason = status.canonical_reason().unwrap_or("请求失败");
        return Err(format!(
            "云端账号池返回 HTTP {}（{reason}）",
            status.as_u16()
        ));
    }

    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("读取云端账号池响应失败：{e}"))?;
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(format!("云端账号池响应过大：{} 字节", body.len()));
    }

    let text =
        std::str::from_utf8(&body).map_err(|_| "云端账号池响应不是有效的 UTF-8".to_string())?;
    parse_pool(text)
}

/// 一次同步的结果。
#[derive(Debug, Clone)]
pub struct PoolSync {
    /// 拉取到的（或缓存回退的）账号池。
    pub pool: CloudPool,
    /// true 表示网络拉取失败、内容来自本地缓存。
    pub from_cache: bool,
    /// 网络拉取失败的原因（仅 `from_cache == true` 时有值）。
    pub network_error: Option<String>,
}

/// 拉取账号池；成功则写缓存，失败则回退到本地缓存。
///
/// 返回值 `Ok` 且 `from_cache == true` 表示“网络失败但缓存可用”；
/// 网络失败且无可用缓存时返回 `Err`，错误信息包含两边原因。
pub async fn sync_pool(cfg: &CloudConfig) -> Result<PoolSync, String> {
    let endpoint = cfg.endpoint();
    if endpoint.is_empty() {
        return Err("未配置云端账号池地址".to_string());
    }

    match fetch_pool(&endpoint).await {
        Ok(pool) => {
            if let Err(e) = save_cache(&pool) {
                logger::warn(&format!("云端账号池缓存写入失败：{e}"));
            }
            Ok(PoolSync {
                pool,
                from_cache: false,
                network_error: None,
            })
        }
        Err(network_error) => match read_cache() {
            Ok(pool) => {
                logger::warn(&format!(
                    "云端账号池拉取失败（{network_error}），已回退到本地缓存"
                ));
                Ok(PoolSync {
                    pool,
                    from_cache: true,
                    network_error: Some(network_error),
                })
            }
            Err(cache_error) => {
                logger::warn(&format!(
                    "云端账号池拉取失败（{network_error}），本地缓存不可用（{cache_error}）"
                ));
                Err(format!(
                    "云端账号池拉取失败：{network_error}；本地缓存不可用：{cache_error}"
                ))
            }
        },
    }
}

/// 阻塞式同步：新建一个 tokio 单线程运行时并执行 [`sync_pool`]。
///
/// 禁止在 UI 线程或已有 tokio 运行时内调用；供后台线程使用。
pub fn sync_pool_blocking(cfg: &CloudConfig) -> Result<PoolSync, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("创建异步运行时失败：{e}"))?;
    rt.block_on(sync_pool(cfg))
}

/// 在独立后台线程执行同步，返回结果 channel；供 UI 线程轮询，避免阻塞界面。
pub fn spawn_sync(cfg: CloudConfig) -> std::sync::mpsc::Receiver<Result<PoolSync, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(sync_pool_blocking(&cfg));
    });
    rx
}

/// 上传本地账号到云端池（PUT /api/pool）。返回上传的账号数量。
pub async fn push_pool(cfg: &CloudConfig, accounts: &[Account]) -> Result<usize, String> {
    let endpoint = cfg.endpoint();
    if endpoint.is_empty() {
        return Err("未配置云端账号池地址".to_string());
    }

    #[derive(Serialize)]
    struct PushAccount {
        name: String,
        remark: String,
        username: String,
        password: String,
    }
    #[derive(Serialize)]
    struct PushPool {
        version: u32,
        accounts: Vec<PushAccount>,
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .user_agent(concat!("SeewoAutoLogin/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败：{e}"))?;

    // 先读取云端现有账号池，与本地待上传账号按 username 合并：本地优先更新，云端已有但本地没有的保留不删。
    let existing = match client.get(&endpoint).send().await {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await.unwrap_or_default();
            CloudPool::parse(&text).map(|p| p.accounts).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for acc in accounts {
        let username = acc.username.trim();
        if username.is_empty() || acc.password.is_empty() {
            continue;
        }
        if !seen.insert(username.to_string()) {
            continue;
        }
        let remark = acc.remark.trim().to_string();
        let name = if !acc.name.trim().is_empty() {
            acc.name.trim().to_string()
        } else if !remark.is_empty() {
            remark.clone()
        } else {
            username.to_string()
        };
        items.push(PushAccount {
            name,
            remark,
            username: username.to_string(),
            password: acc.password.clone(),
        });
    }
    if items.is_empty() {
        return Err("没有可上传的有效账号".to_string());
    }
    for cloud in existing {
        let username = cloud.username.trim();
        if username.is_empty() || cloud.password.is_empty() {
            continue;
        }
        if !seen.insert(username.to_string()) {
            continue;
        }
        items.push(PushAccount {
            name: cloud.name.trim().to_string(),
            remark: cloud.remark.trim().to_string(),
            username: username.to_string(),
            password: cloud.password.clone(),
        });
    }
    let count = items.len();

    let mut req = client
        .put(&endpoint)
        .json(&PushPool { version: POOL_VERSION, accounts: items });
    let token = cfg.admin_token.trim();
    if !token.is_empty() {
        req = req.header("x-admin-token", token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("上传云端账号池失败：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "云端账号池返回 HTTP {}（{}）",
            status.as_u16(),
            body.chars().take(200).collect::<String>()
        ));
    }
    Ok(count)
}

/// 阻塞式上传：新建 tokio 单线程运行时并执行 [`push_pool`]。
pub fn push_pool_blocking(cfg: &CloudConfig, accounts: &[Account]) -> Result<usize, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("创建异步运行时失败：{e}"))?;
    rt.block_on(push_pool(cfg, accounts))
}

/// 在独立后台线程执行上传。
pub fn spawn_push(
    cfg: CloudConfig,
    accounts: Vec<Account>,
) -> std::sync::mpsc::Receiver<Result<usize, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(push_pool_blocking(&cfg, &accounts));
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    const POOL_JSON: &str = r#"{
        "version": 1,
        "updated_at": "2026-01-02T00:00:00Z",
        "accounts": [
            { "name": "高一(3)班", "username": " 13800000000 ", "password": "pw-138" },
            { "name": "重复项应被丢弃", "username": "13800000000", "password": "pw-dup" },
            { "username": "13900000000", "password": "pw-139" },
            { "name": "高一(5)班", "username": "13600000000", "password": "pw-136" }
        ]
    }"#;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "seewo-cloud-{tag}-{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建测试临时目录");
        dir
    }

    fn local_account(id: &str, username: &str, password: &str, source: &str) -> Account {
        Account {
            id: id.to_string(),
            name: username.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            source: source.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn cloud_config_defaults() {
        let cfg = CloudConfig::default();
        assert_eq!(cfg.url, DEFAULT_POOL_URL);
        assert_eq!(cfg.url, "https://seewo.510902.xyz/api/pool");
        assert!(cfg.is_configured());
        assert!(!cfg.auto_sync);
        assert!(cfg.last_sync.is_none());

        // 字段缺失时都能用默认值补齐（默认地址即写死的自定义域名）
        let from_empty: CloudConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, cfg);
        let partial: CloudConfig =
            serde_json::from_str(r#"{"url":"https://pool.example.workers.dev/api/pool"}"#)
                .unwrap();
        assert_eq!(partial.url, "https://pool.example.workers.dev/api/pool");
        assert!(!partial.auto_sync);
        assert!(partial.last_sync.is_none());
    }

    #[test]
    fn cloud_config_endpoint_and_roundtrip() {
        let mut cfg = CloudConfig {
            url: "https://pool.example.workers.dev".to_string(),
            auto_sync: true,
            last_sync: None,
            admin_token: String::new(),
        };
        assert!(cfg.is_configured());
        assert_eq!(
            cfg.endpoint(),
            "https://pool.example.workers.dev/api/pool"
        );

        cfg.stamp_last_sync();
        assert!(cfg
            .last_sync
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false));

        let json = serde_json::to_string(&cfg).unwrap();
        let back: CloudConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn parse_pool_trims_and_dedupes() {
        let pool = parse_pool(POOL_JSON).expect("合法池应解析成功");
        assert_eq!(pool.version, 1);
        assert_eq!(pool.updated_at.as_deref(), Some("2026-01-02T00:00:00Z"));
        assert_eq!(pool.accounts.len(), 3);

        assert_eq!(pool.accounts[0].name, "高一(3)班");
        assert_eq!(pool.accounts[0].username, "13800000000");
        // 去重保留第一次出现的条目，密码不被重复项覆盖
        assert_eq!(pool.accounts[0].password, "pw-138");

        assert_eq!(pool.accounts[1].username, "13900000000");
        assert_eq!(pool.accounts[1].name, "");
        assert_eq!(pool.accounts[1].password, "pw-139");

        assert_eq!(pool.accounts[2].name, "高一(5)班");
        assert_eq!(pool.accounts[2].username, "13600000000");
    }

    #[test]
    fn parse_pool_accepts_empty_and_null_updated_at() {
        let pool = parse_pool(r#"{"version":1,"updated_at":null,"accounts":[]}"#).unwrap();
        assert!(pool.accounts.is_empty());
        assert!(pool.updated_at.is_none());

        // version 缺失时默认 1
        let pool = parse_pool(r#"{"updated_at":null,"accounts":[]}"#).unwrap();
        assert_eq!(pool.version, 1);
    }

    #[test]
    fn parse_pool_keeps_password_verbatim() {
        let pool = parse_pool(r#"{"accounts":[{"username":"138","password":"  p w  "}]}"#).unwrap();
        assert_eq!(pool.accounts[0].password, "  p w  ");
        assert_eq!(pool.accounts[0].name, "");
    }

    #[test]
    fn parse_pool_rejects_invalid_entries() {
        let err = parse_pool(r#"{"accounts":[{"username":"   ","password":"x"}]}"#).unwrap_err();
        assert!(err.contains("username"), "err={err}");

        let err = parse_pool(r#"{"accounts":[{"username":"138","password":""}]}"#).unwrap_err();
        assert!(err.contains("password"), "err={err}");

        // 缺失 password / username 等价于空串，同样被校验拒绝
        let err = parse_pool(r#"{"accounts":[{"username":"138"}]}"#).unwrap_err();
        assert!(err.contains("password"), "err={err}");
        let err = parse_pool(r#"{"accounts":[{"password":"x"}]}"#).unwrap_err();
        assert!(err.contains("username"), "err={err}");

        // 合法条目后面跟着非法条目时整体失败
        let err = parse_pool(
            r#"{"accounts":[{"username":"138","password":"ok"},{"username":"","password":"x"}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("username"), "err={err}");
    }

    #[test]
    fn parse_pool_rejects_non_pool_json() {
        // 错误响应不能被当成空池
        assert!(parse_pool(r#"{"error":"unauthorized"}"#).is_err());
        assert!(parse_pool(r#"{"version":1,"updated_at":null}"#).is_err());
        assert!(parse_pool("not json").is_err());
        assert!(parse_pool("[]").is_err());
        assert!(parse_pool("null").is_err());
    }

    #[test]
    fn merge_prefers_local_and_appends_cloud() {
        let mut local = vec![
            local_account("acc-1", "13800000000", "local-pw", SOURCE_LOCAL),
            local_account("acc-2", " 13700000000 ", "legacy-pw", ""),
        ];
        let cloud = parse_pool(POOL_JSON).unwrap();

        let report = merge_accounts(&mut local, &cloud);
        assert_eq!(report.added, 2); // 13900000000、13600000000
        assert_eq!(report.skipped_existing, 1); // 13800000000 本地已有
        assert_eq!(report.skipped_invalid, 0);
        assert_eq!(local.len(), 4);

        // 本地优先：本地账号原样保留（密码、source、原始 username 都不动）
        assert_eq!(local[0].password, "local-pw");
        assert_eq!(local[0].source, SOURCE_LOCAL);
        assert_eq!(local[1].username, " 13700000000 ");
        assert_eq!(local[1].password, "legacy-pw");

        // 云端 name 为空时回退为 username
        let added_unnamed = &local[2];
        assert_eq!(added_unnamed.username, "13900000000");
        assert_eq!(added_unnamed.name, "13900000000");
        assert_eq!(added_unnamed.password, "pw-139");
        assert_eq!(added_unnamed.source, SOURCE_CLOUD);
        assert!(added_unnamed.id.starts_with("cloud-"));

        // 云端给出 name 时保留
        let added_named = &local[3];
        assert_eq!(added_named.username, "13600000000");
        assert_eq!(added_named.name, "高一(5)班");
        assert_eq!(added_named.password, "pw-136");
        assert_eq!(added_named.source, SOURCE_CLOUD);

        // id 非空且唯一
        let ids: HashSet<&str> = local.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids.len(), local.len());
        assert!(local.iter().all(|a| !a.id.is_empty()));

        // 幂等：再次合并不会重复追加
        let report = merge_accounts(&mut local, &cloud);
        assert_eq!(report.added, 0);
        assert_eq!(report.skipped_existing, 3);
        assert_eq!(local.len(), 4);
    }

    #[test]
    fn merge_skips_invalid_and_in_pool_duplicates() {
        // 直接构造未经 validated() 的池，验证合并函数自身的防御逻辑
        let pool = CloudPool {
            version: 1,
            updated_at: None,
            accounts: vec![
                CloudAccount {
                    name: String::new(),
                    username: "  ".to_string(),
                    password: "x".to_string(),
                    ..Default::default()
                },
                CloudAccount {
                    name: String::new(),
                    username: "138".to_string(),
                    password: String::new(),
                    ..Default::default()
                },
                CloudAccount {
                    name: String::new(),
                    username: "136".to_string(),
                    password: "pw".to_string(),
                    ..Default::default()
                },
                CloudAccount {
                    name: String::new(),
                    username: " 136 ".to_string(),
                    password: "pw2".to_string(),
                    ..Default::default()
                },
            ],
        };
        let mut local = Vec::new();
        let report = merge_accounts(&mut local, &pool);
        assert_eq!(report.added, 1);
        assert_eq!(report.skipped_invalid, 2);
        assert_eq!(report.skipped_existing, 1);
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].username, "136");
        assert_eq!(local[0].password, "pw");
    }

    #[test]
    fn merge_into_empty_local() {
        let mut local = Vec::new();
        let pool = parse_pool(POOL_JSON).unwrap();
        let report = merge_accounts(&mut local, &pool);
        assert_eq!(report.added, 3);
        assert_eq!(local.len(), 3);
        assert!(local.iter().all(|a| a.source == SOURCE_CLOUD));
    }

    #[test]
    fn cache_roundtrip_in_temp_dir() {
        let base = unique_temp_dir("cache");
        // 传入尚不存在的子目录，验证保存时会自动创建
        let dir = base.join("nested");
        let pool = parse_pool(POOL_JSON).unwrap();

        save_cache_to(&dir, &pool).expect("缓存写入");
        assert!(cache_path_in(&dir).exists());
        assert!(!dir.join("cloud-cache.json.tmp").exists());

        let loaded = read_cache_from(&dir).expect("缓存读取");
        assert_eq!(loaded, pool);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cache_overwrite_and_corruption() {
        let dir = unique_temp_dir("cache-overwrite");
        let pool = parse_pool(POOL_JSON).unwrap();
        save_cache_to(&dir, &pool).unwrap();

        let empty = CloudPool {
            version: 1,
            updated_at: None,
            accounts: Vec::new(),
        };
        save_cache_to(&dir, &empty).unwrap();
        assert_eq!(read_cache_from(&dir).unwrap(), empty);

        fs::write(cache_path_in(&dir), "{ not json").unwrap();
        let err = read_cache_from(&dir).unwrap_err();
        assert!(err.contains("云端缓存"), "err={err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_missing_is_error() {
        let dir = unique_temp_dir("cache-missing");
        assert!(read_cache_from(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_read_normalizes_pool() {
        let dir = unique_temp_dir("cache-normalize");
        fs::write(cache_path_in(&dir), POOL_JSON).unwrap();
        let pool = read_cache_from(&dir).unwrap();
        assert_eq!(pool.accounts.len(), 3);
        assert_eq!(pool.accounts[0].username, "13800000000");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_cache_path_is_under_data_dir() {
        assert_eq!(cache_path(), config::data_dir().join(CACHE_FILE_NAME));
    }

    #[test]
    fn url_normalization() {
        assert_eq!(normalize_url(""), "");
        assert_eq!(normalize_url("   "), "");
        assert_eq!(
            normalize_url("https://pool.example.workers.dev"),
            "https://pool.example.workers.dev/api/pool"
        );
        assert_eq!(
            normalize_url("https://pool.example.workers.dev/"),
            "https://pool.example.workers.dev/api/pool"
        );
        assert_eq!(
            normalize_url(" https://pool.example.workers.dev/api/pool/ "),
            "https://pool.example.workers.dev/api/pool"
        );
        assert_eq!(
            normalize_url("https://pool.example.workers.dev/api/pool"),
            "https://pool.example.workers.dev/api/pool"
        );
        assert_eq!(
            normalize_url("http://127.0.0.1:8787"),
            "http://127.0.0.1:8787/api/pool"
        );
        assert_eq!(
            normalize_url("pool.example.workers.dev"),
            "https://pool.example.workers.dev/api/pool"
        );
        assert_eq!(
            normalize_url("https://pool.example.workers.dev/custom"),
            "https://pool.example.workers.dev/custom"
        );
    }
}
