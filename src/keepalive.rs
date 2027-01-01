//! 后台保活：在凭据失效前主动续期（移植自 C# `App.KeepAlive.cs`）。
//!
//! - 每 5 分钟检查一轮（启动 20 秒后跑第一轮）；
//! - 有 token 的账号（扫码/已登录）每 15 分钟用 `exchange` 换发新 token；
//! - 只有密码的账号每 6 小时重新登录一次（避免高频登录触发 4906/4909 风控）；
//! - 失败分类：验证码 2 小时、网络/服务端 1/5/15/30 分钟退避、凭据第一次 warn 15 分钟、第二次 bad；
//! - 状态写回 `Config`（UI 线程每秒同步显示）。

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::auth::{
    self, SeewoAuthService, SeewoFailureKind, SeewoUserInfo,
};
use crate::config;
use crate::logger;

/// 单个账号一轮刷新的结果。
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    pub ok: bool,
    pub token: Option<String>,
    pub user_info: Option<SeewoUserInfo>,
    pub message: String,
    pub kind: SeewoFailureKind,
}

/// 是否应在本轮处理该账号（时间/状态过滤，不发起网络请求）。
pub fn should_attempt(account: &config::Account, now: DateTime<Utc>, force: bool) -> bool {
    if account.is_placeholder {
        return false;
    }
    if !force && account.health_state == "bad" {
        let recent = account
            .last_health_check_at_utc
            .map_or(false, |t| now.signed_duration_since(t) < chrono::Duration::minutes(15));
        if recent {
            return false;
        }
    }
    if !force {
        if let Some(next) = account.next_retry_at_utc {
            if now < next {
                return false;
            }
        }
    }
    let interval = auth::keep_alive_interval(account.has_token());
    if !force
        && !auth::should_refresh_now(now, account.last_token_exchange_at_utc, interval)
    {
        return false;
    }
    account.has_token() || account.has_password()
}

/// 刷新单个账号的凭据：优先用 token 换发，失败且有密码时用密码兜底。
async fn refresh_account(account: &config::Account) -> RefreshOutcome {
    let mut fallback_note: Option<String> = None;

    if account.has_token() {
        let mut svc = SeewoAuthService::new();
        svc.restore_qr_session(Some(&account.token), account.user_info.clone());
        let r = svc.exchange_current_token_async().await;
        if r.success {
            return RefreshOutcome {
                ok: true,
                token: r.token,
                user_info: r.user_info.or_else(|| account.user_info.clone()),
                message: "已自动续期".into(),
                kind: SeewoFailureKind::None,
            };
        }
        let kind = r.failure_kind;
        if kind == SeewoFailureKind::Network || kind == SeewoFailureKind::Server {
            return RefreshOutcome {
                ok: false,
                token: None,
                user_info: None,
                message: r.error_message.unwrap_or_else(|| "Token 换发失败".into()),
                kind,
            };
        }
        if !account.has_password() {
            return RefreshOutcome {
                ok: false,
                token: None,
                user_info: None,
                message: "扫码令牌已失效，需要重新扫码添加".into(),
                kind: SeewoFailureKind::Credential,
            };
        }
        fallback_note = Some("扫码凭据已失效，已改用密码续期".into());
        logger::warn(&format!(
            "[KeepAlive] 扫码凭据不可用，改用密码续期; account-id={}",
            account.id
        ));
    }

    if account.has_password() {
        let mut svc = SeewoAuthService::new();
        let r = svc.login_async(&account.username, &account.password).await;
        if r.success {
            return RefreshOutcome {
                ok: true,
                token: r.token,
                user_info: r.user_info,
                message: fallback_note.unwrap_or_else(|| "已自动重新登录".into()),
                kind: SeewoFailureKind::None,
            };
        }
        return RefreshOutcome {
            ok: false,
            token: None,
            user_info: None,
            message: r
                .error_message
                .unwrap_or_else(|| "密码登录失败".into()),
            kind: r.failure_kind,
        };
    }

    RefreshOutcome {
        ok: false,
        token: None,
        user_info: None,
        message: "没有可用于续期的凭据".into(),
        kind: SeewoFailureKind::Credential,
    }
}

/// 把刷新结果写回账号（健康状态机，与 C# 一致）。
fn apply_outcome(account: &mut config::Account, outcome: RefreshOutcome, now: DateTime<Utc>) -> bool {
    account.last_health_check_at_utc = Some(now);

    if outcome.ok {
        account.token = outcome.token.unwrap_or_default();
        if outcome.user_info.is_some() {
            account.user_info = outcome.user_info;
        }
        account.health_state = "ok".into();
        account.health_message = outcome.message;
        account.last_token_exchange_at_utc = Some(now);
        account.next_retry_at_utc = None;
        account.transient_failure_count = 0;
        return true;
    }

    let message = outcome.message;
    match outcome.kind {
        SeewoFailureKind::Captcha => {
            account.transient_failure_count = account.transient_failure_count.saturating_add(1);
            account.next_retry_at_utc = Some(now + chrono::Duration::hours(2));
            account.health_state = "warn".into();
            account.health_message = "希沃要求图片验证码（登录频率过高触发风控），约 2 小时后自动重试；也可在希沃白板里手动登录一次解除".into();
        }
        SeewoFailureKind::Network | SeewoFailureKind::Server => {
            account.transient_failure_count = account.transient_failure_count.saturating_add(1);
            let delay = auth::keep_alive_transient_backoff(account.transient_failure_count);
            account.next_retry_at_utc = Some(now + chrono::Duration::from_std(delay).unwrap_or_else(|_| chrono::Duration::minutes(1)));
            account.health_state = "warn".into();
            account.health_message = format!("网络异常，{}后自动重试：{message}", auth::humanize_minutes(delay));
        }
        _ => {
            // 凭据类失败：第一次先给一次机会（warn 15 分钟后重试），第二次及以上才标 bad。
            if account.transient_failure_count < 1 {
                account.transient_failure_count = account.transient_failure_count.saturating_add(1);
                account.health_state = "warn".into();
                account.health_message = format!("{message}（15 分钟后自动重试）");
                account.next_retry_at_utc = Some(now + chrono::Duration::minutes(15));
            } else {
                account.health_state = "bad".into();
                account.health_message = message;
                account.next_retry_at_utc = None;
            }
        }
    }
    false
}

/// 跑一轮保活。`force=true` 忽略时间间隔（供「全部续期」按钮使用）。
/// 返回（续期成功数, 需要处理数）。
pub fn run_keepalive(
    config: &Arc<Mutex<config::Config>>,
    dir: &Path,
    force: bool,
    only_account_id: Option<&str>,
) -> (usize, usize) {
    let now = Utc::now();
    let snapshot: Vec<config::Account> = {
        let Ok(cfg) = config.lock() else {
            return (0, 0);
        };
        cfg.accounts
            .iter()
            .filter(|a| {
                only_account_id
                    .map_or(true, |id| a.id == id)
                    && should_attempt(a, now, force)
            })
            .cloned()
            .collect()
    };
    if snapshot.is_empty() {
        return (0, 0);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            logger::error(&format!("[KeepAlive] 运行时创建失败: {e}"));
            return (0, 0);
        }
    };

    let mut results: Vec<(String, RefreshOutcome)> = Vec::with_capacity(snapshot.len());
    for account in snapshot {
        let outcome = rt.block_on(refresh_account(&account));
        results.push((account.id, outcome));
    }

    let mut refreshed = 0usize;
    let mut failed = 0usize;
    let mut transient = 0usize;
    let now = Utc::now();
    {
        let Ok(mut cfg) = config.lock() else {
            return (0, 0);
        };
        for (id, outcome) in results {
            let Some(acc) = cfg.accounts.iter_mut().find(|a| a.id == id) else {
                continue;
            };
            let ok = apply_outcome(acc, outcome, now);
            if ok {
                refreshed += 1;
            } else if acc.health_state == "bad" {
                failed += 1;
            } else {
                transient += 1;
            }
        }
        cfg.save(dir);
    }

    if refreshed > 0 || failed > 0 || transient > 0 {
        logger::info(&format!(
            "[KeepAlive] 本轮完成：续期 {refreshed} 个，失败 {failed} 个，暂缓 {transient} 个"
        ));
    }
    (refreshed, failed)
}

/// 启动后台保活线程：启动 20 秒后第一轮，之后每 5 分钟一轮。
pub fn start_background(config: Arc<Mutex<config::Config>>, dir: std::path::PathBuf) {
    let _ = std::thread::Builder::new()
        .name("seewo-keepalive".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(20));
            loop {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_keepalive(&config, &dir, false, None);
                }));
                std::thread::sleep(auth::KEEPALIVE_TICK);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc(token: &str, password: &str) -> config::Account {
        config::Account {
            id: "a".into(),
            username: "u".into(),
            token: token.into(),
            password: password.into(),
            ..Default::default()
        }
    }

    #[test]
    fn should_attempt_respects_intervals() {
        let now = Utc::now();
        let mut a = acc("t", "");
        a.last_token_exchange_at_utc = Some(now - chrono::Duration::minutes(5));
        assert!(!should_attempt(&a, now, false));
        assert!(should_attempt(&a, now, true));
        a.last_token_exchange_at_utc = Some(now - chrono::Duration::minutes(16));
        assert!(should_attempt(&a, now, false));
    }

    #[test]
    fn should_attempt_skips_placeholder_and_backoff() {
        let now = Utc::now();
        let mut a = acc("t", "");
        a.is_placeholder = true;
        assert!(!should_attempt(&a, now, true));
        a.is_placeholder = false;
        a.next_retry_at_utc = Some(now + chrono::Duration::minutes(5));
        assert!(!should_attempt(&a, now, false));
        assert!(should_attempt(&a, now, true));
    }

    #[test]
    fn apply_credential_failure_warn_then_bad() {
        let now = Utc::now();
        let mut a = acc("", "p");
        let fail = || RefreshOutcome {
            ok: false,
            token: None,
            user_info: None,
            message: "密码不正确".into(),
            kind: SeewoFailureKind::Credential,
        };
        assert!(!apply_outcome(&mut a, fail(), now));
        assert_eq!(a.health_state, "warn");
        assert!(!apply_outcome(&mut a, fail(), now));
        assert_eq!(a.health_state, "bad");
    }

    #[test]
    fn apply_captcha_backoff_two_hours() {
        let now = Utc::now();
        let mut a = acc("", "p");
        let out = RefreshOutcome {
            ok: false,
            token: None,
            user_info: None,
            message: "需要验证码".into(),
            kind: SeewoFailureKind::Captcha,
        };
        assert!(!apply_outcome(&mut a, out, now));
        assert_eq!(a.health_state, "warn");
        assert_eq!(a.next_retry_at_utc, Some(now + chrono::Duration::hours(2)));
    }
}
