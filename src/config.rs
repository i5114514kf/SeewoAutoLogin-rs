use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::auth::SeewoUserInfo;
use crate::cloud::CloudConfig;
use crate::dpapi;
use crate::logger;

/// Rust 版数据目录：%LOCALAPPDATA%\SeewoAutoLogin\rs
/// 与 C# 版（%LOCALAPPDATA%\SeewoAutoLogin）分开，避免互相覆盖。
pub fn data_dir() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(v) if !v.is_empty() => PathBuf::from(v).join("SeewoAutoLogin").join("rs"),
        _ => std::env::temp_dir().join("SeewoAutoLogin-rs"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema: u32,
    pub accounts: Vec<Account>,
    pub cloud: CloudConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: 1,
            accounts: Vec::new(),
            cloud: CloudConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Account {
    pub id: String,
    /// 希沃登录后得到的昵称（或云端池的 name）。
    pub name: String,
    /// 用户手动填写的备注名，显示时优先于 `name`。
    #[serde(default)]
    pub remark: String,
    pub username: String,
    /// 密码：内存中为明文；`Config::save` 落盘时用 DPAPI 加密。
    pub password: String,
    /// 账号来源："local"（本地）/ "cloud"（云端同步）
    #[serde(default)]
    pub source: String,
    /// 登录令牌：内存中为明文；落盘时用 DPAPI 加密。
    #[serde(default)]
    pub token: String,
    /// 上次登录/校验得到的用户信息。
    #[serde(default)]
    pub user_info: Option<SeewoUserInfo>,
    /// 健康状态：""（未检查）/ "ok" / "warn"（暂缓重试）/ "bad"（需要处理）
    #[serde(default)]
    pub health_state: String,
    #[serde(default)]
    pub health_message: String,
    /// 上次成功续期的时间（UTC）。
    #[serde(default)]
    pub last_token_exchange_at_utc: Option<DateTime<Utc>>,
    /// 临时性故障的退避截止时间（UTC）。
    #[serde(default)]
    pub next_retry_at_utc: Option<DateTime<Utc>>,
    /// 上次健康检查的时间（UTC）。
    #[serde(default)]
    pub last_health_check_at_utc: Option<DateTime<Utc>>,
    /// 连续临时失败次数（用于退避）。
    #[serde(default)]
    pub transient_failure_count: u32,
    /// 占位账号（假账号）不参与保活。
    #[serde(default)]
    pub is_placeholder: bool,
}

impl Account {
    /// 显示名：优先用户备注 `remark`，其次 `name`，最后回退为 username。
    pub fn display_name(&self) -> String {
        if !self.remark.trim().is_empty() {
            self.remark.trim().to_string()
        } else if !self.name.trim().is_empty() {
            self.name.trim().to_string()
        } else {
            self.username.clone()
        }
    }

    /// 脱敏联系方式（与原 C# `MaskPhone` 一致）：
    /// 数字 ≥7 位取 3 + **** + 末 4；≥4 位取 1 + *** + 末 1；否则原样。
    pub fn masked_contact(&self) -> String {
        // 优先用登录用的账号（手机号等），希沃返回的 user_info 字段可能是加密串
        let login = self.username.trim();
        if !login.is_empty() {
            return mask_contact(login);
        }
        let phone = self
            .user_info
            .as_ref()
            .map(|u| u.phone.trim())
            .filter(|p| !p.is_empty())
            .unwrap_or("");
        mask_contact(phone)
    }

    pub fn has_token(&self) -> bool {
        !self.token.trim().is_empty()
    }

    pub fn has_password(&self) -> bool {
        !self.password.is_empty()
    }
}

/// 脱敏任意联系方式字符串（手机号/用户名）。
pub fn mask_contact(raw: &str) -> String {
    let digits: Vec<char> = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 7 {
        let head: String = digits.iter().take(3).collect();
        let tail: String = digits.iter().skip(digits.len() - 4).collect();
        format!("{head}****{tail}")
    } else if digits.len() >= 4 {
        format!("{}***{}", digits[0], digits[digits.len() - 1])
    } else {
        raw.to_string()
    }
}

/// 解密一个字段：带 DPAPI 前缀则解密；解密失败时保留原值并记日志。
fn decrypt_field(value: &str) -> String {
    if value.is_empty() || !dpapi::is_protected(value) {
        return value.to_string();
    }
    match dpapi::unprotect(value) {
        Ok(plain) => plain,
        Err(e) => {
            logger::warn(&format!("DPAPI 解密失败（{e}），保留原值"));
            value.to_string()
        }
    }
}

impl Config {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("config.json");
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Config>(&text) {
            Ok(mut cfg) => {
                let mut migrated = false;
                for a in &mut cfg.accounts {
                    let p = decrypt_field(&a.password);
                    if p != a.password {
                        a.password = p;
                        migrated = true;
                    }
                    let t = decrypt_field(&a.token);
                    if t != a.token {
                        a.token = t;
                        migrated = true;
                    }
                }
                // 迁移：旧配置未填账号池地址时，写入写死的默认云端地址
                if cfg.cloud.url.trim().is_empty() {
                    cfg.cloud.url = crate::cloud::DEFAULT_POOL_URL.to_string();
                    migrated = true;
                }
                // 迁移：管理令牌留空时补默认值（界面上不再提供令牌输入框）
                if cfg.cloud.admin_token.trim().is_empty() {
                    cfg.cloud.admin_token = crate::cloud::DEFAULT_ADMIN_TOKEN.to_string();
                    migrated = true;
                }
                // 迁移：明文密码/令牌落盘为 DPAPI 密文
                if migrated {
                    cfg.save(dir);
                }
                cfg
            }
            Err(e) => {
                logger::warn(&format!(
                    "config.json 解析失败（{e}），备份后以默认配置启动"
                ));
                let backup = dir.join(format!(
                    "config.broken-{}.json",
                    chrono::Local::now().format("%Y%m%d-%H%M%S")
                ));
                let _ = fs::rename(&path, backup);
                Self::default()
            }
        }
    }

    /// 原子写入：先写临时文件，再 rename 覆盖。密码/令牌用 DPAPI 加密后落盘。
    pub fn save(&self, dir: &Path) {
        if fs::create_dir_all(dir).is_err() {
            logger::error("配置目录创建失败");
            return;
        }
        let path = dir.join("config.json");
        let tmp = dir.join("config.json.tmp");

        let mut disk = self.clone();
        for a in &mut disk.accounts {
            if !a.password.is_empty() && !dpapi::is_protected(&a.password) {
                match dpapi::protect(&a.password) {
                    Ok(enc) => a.password = enc,
                    Err(e) => logger::warn(&format!("密码加密失败，按原样保存：{e}")),
                }
            }
            if !a.token.is_empty() && !dpapi::is_protected(&a.token) {
                match dpapi::protect(&a.token) {
                    Ok(enc) => a.token = enc,
                    Err(e) => logger::warn(&format!("令牌加密失败，按原样保存：{e}")),
                }
            }
        }

        let Ok(json) = serde_json::to_string_pretty(&disk) else {
            logger::error("配置序列化失败");
            return;
        };
        if fs::write(&tmp, json).is_err() {
            logger::error("配置临时文件写入失败");
            return;
        }
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
            logger::error("配置写入失败");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_phone_matches_csharp_rules() {
        let mut a = Account {
            username: "13812345678".into(),
            ..Default::default()
        };
        assert_eq!(a.masked_contact(), "138****5678");
        a.username = "1234".into();
        assert_eq!(a.masked_contact(), "1***4");
        a.username = "12".into();
        assert_eq!(a.masked_contact(), "12");
    }

    #[test]
    fn display_name_falls_back_to_username() {
        let a = Account {
            username: "u1".into(),
            ..Default::default()
        };
        assert_eq!(a.display_name(), "u1");
        let b = Account {
            name: "张三".into(),
            username: "u1".into(),
            ..Default::default()
        };
        assert_eq!(b.display_name(), "张三");
    }

    #[test]
    fn display_name_prefers_remark() {
        let a = Account {
            name: "张三".into(),
            remark: "高一(3)班".into(),
            username: "u1".into(),
            ..Default::default()
        };
        assert_eq!(a.display_name(), "高一(3)班");
        let b = Account {
            name: "张三".into(),
            remark: "   ".into(),
            username: "u1".into(),
            ..Default::default()
        };
        assert_eq!(b.display_name(), "张三");
    }
}
