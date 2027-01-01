//! hosts 文件映射：`local.id.seewo.com` -> `127.0.0.1`
//!
//! 移植自 C# `Services/HostsFileService.cs`：
//! - 只在需要时改写 hosts（幂等）：已存在正确的 `127.0.0.1 local.id.seewo.com` 映射则不改动；
//! - 存在错误映射（例如指向其它 IP）时**就地修正**为 `127.0.0.1`；
//! - 正确映射缺少 `# SeewoAutoLogin` 标记时补上标记（与 C# 一致）；
//! - 修改前备份一次到 `hosts.seewoautologin.bak`（已存在则不覆盖）；
//! - 保留 hosts 原有编码（UTF-8 / UTF-8 BOM / UTF-16LE / Latin-1）与其它所有行；
//! - 写入走临时文件 + 原子替换，失败时退回直接覆盖；写入后再次校验，校验不过返回 Err；
//! - 通过环境变量 `SEEWO_HOSTS_PATH` 可覆盖 hosts 路径（仅测试/诊断用，默认系统路径）。
//!
//! 与 C# 的差异：
//! - C# 只做「缺映射就追加一行」，不会修正指向其它 IP 的旧映射；这里按要求就地修正；
//! - C# 的 `TryRemoveMapping`（移除映射）未移植（网关启动只需要确保映射存在）。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::logger;

/// 需要映射到本机回环地址的主机名。
pub const HOST_NAME: &str = "local.id.seewo.com";
/// 映射目标地址。
pub const LOOPBACK_IP: &str = "127.0.0.1";
/// 写入行尾标记（C# `HostsFileService.Marker`）。
pub const MARKER: &str = "# SeewoAutoLogin";
/// 覆盖 hosts 路径的环境变量（仅测试/诊断用）。
pub const HOSTS_PATH_ENV: &str = "SEEWO_HOSTS_PATH";
/// hosts 备份文件后缀（C# 用 `HostsPath + ".seewoautologin.bak"`）。
const BACKUP_SUFFIX: &str = ".seewoautologin.bak";
/// 临时文件名（与 hosts 同目录）。
const TEMP_FILE_NAME: &str = "hosts.seewoautologin.tmp";

/// hosts 中 `local.id.seewo.com` 映射的当前状态（对应 C# `HostsFileService.MappingState`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingState {
    /// 存在生效的 `127.0.0.1 local.id.seewo.com` 映射。
    Active,
    /// 没有任何该主机名的映射行。
    Missing,
    /// 只有被注释掉的映射（`# 127.0.0.1 local.id.seewo.com`）。
    Commented,
    /// 存在生效映射，但指向了 `127.0.0.1` 以外的地址。
    WrongIp,
    /// hosts 文件无法读取（不存在 / 无权限）。
    Unreadable,
}

impl MappingState {
    /// 对应 C# `DescribeState` 的中文描述（用于日志/界面提示）。
    pub fn describe(&self) -> &'static str {
        match self {
            MappingState::Active => "已映射到 127.0.0.1",
            MappingState::Missing => "缺少映射",
            MappingState::Commented => "映射被注释掉",
            MappingState::WrongIp => "指向了其它 IP",
            MappingState::Unreadable => "hosts 无法读取",
        }
    }
}

/// 当前生效的 hosts 路径（受 `SEEWO_HOSTS_PATH` 影响）。
pub fn hosts_path() -> PathBuf {
    match std::env::var_os(HOSTS_PATH_ENV) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts"),
    }
}

/// 当前 hosts 是否已存在生效的 `local.id.seewo.com -> 127.0.0.1` 映射（对应 C# `HasLoopbackMapping`）。
pub fn has_loopback_mapping() -> bool {
    has_loopback_mapping_at(&hosts_path())
}

/// 读取当前 hosts 的映射状态（诊断用）。
pub fn mapping_state() -> MappingState {
    mapping_state_at(&hosts_path())
}

/// 读取指定 hosts 文件的映射状态。
pub fn mapping_state_at(path: &Path) -> MappingState {
    match fs::read(path) {
        Ok(bytes) => {
            let (text, _) = decode_hosts(&bytes);
            mapping_state_of_text(&text)
        }
        Err(_) => MappingState::Unreadable,
    }
}

/// 指定 hosts 文件中是否存在生效的 `local.id.seewo.com -> 127.0.0.1` 映射。
pub fn has_loopback_mapping_at(path: &Path) -> bool {
    mapping_state_at(path) == MappingState::Active
}

/// 确保 hosts 中存在 `127.0.0.1 local.id.seewo.com` 映射。
///
/// 返回值：`Ok(true)` = 本次发生了修改；`Ok(false)` = 已存在正确映射、未改动；
/// `Err(原因)` = 读取/写入/校验失败（原因含中文说明，可直接拼进用户提示）。
pub fn ensure_loopback_mapping() -> Result<bool, String> {
    ensure_loopback_mapping_at(&hosts_path())
}

/// 同 [`ensure_loopback_mapping`]，但作用于指定 hosts 路径（便于测试与诊断）。
pub fn ensure_loopback_mapping_at(path: &Path) -> Result<bool, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            let msg = if e.kind() == io::ErrorKind::NotFound {
                format!("hosts 文件不存在：{}", path.display())
            } else {
                format!("读取 hosts 文件失败（{}）：{e}", path.display())
            };
            logger::warn(&format!("[hosts] {msg}"));
            return Err(msg);
        }
    };

    let (text, encoding) = decode_hosts(&bytes);
    let mut lines = split_lines(&text);
    let changed = ensure_mapping_in_lines(&mut lines);
    if !changed {
        return Ok(false);
    }

    backup_once(path);

    let content = join_lines(&lines);
    let out_bytes = encode_text(&content, encoding);
    if let Err(e) = write_atomic(path, &out_bytes) {
        let msg = format!("写入 hosts 文件失败（{}）：{e}", path.display());
        logger::warn(&format!("[hosts] {msg}"));
        return Err(msg);
    }

    if !has_loopback_mapping_at(path) {
        let msg = format!(
            "写入后校验失败：{} 中仍缺少 {HOST_NAME} -> {LOOPBACK_IP} 的映射",
            path.display()
        );
        logger::warn(&format!("[hosts] {msg}"));
        return Err(msg);
    }

    logger::info(&format!(
        "[hosts] 已更新 hosts 映射：{LOOPBACK_IP} {HOST_NAME}（{}）",
        path.display()
    ));
    Ok(true)
}

// ===========================================================================
// 行解析（纯逻辑，便于单测）
// ===========================================================================

/// 把一行拆成「有效部分」与「注释部分」（第一个 `#` 之后，含 `#`）。
fn split_comment(line: &str) -> (&str, Option<&str>) {
    match line.find('#') {
        Some(idx) => (&line[..idx], Some(&line[idx..])),
        None => (line, None),
    }
}

fn tokens_of(s: &str) -> Vec<&str> {
    s.split([' ', '\t'])
        .filter(|token| !token.is_empty())
        .collect()
}

fn contains_host_token(tokens: &[&str]) -> bool {
    tokens
        .iter()
        .any(|token| token.eq_ignore_ascii_case(HOST_NAME))
}

fn contains_marker(line: &str) -> bool {
    line.to_ascii_lowercase()
        .contains(&MARKER.to_ascii_lowercase())
}

/// 把行首第一个空白分隔的 token（IP 列）替换为 `replacement`。
fn replace_first_token(line: &str, replacement: &str) -> String {
    let trimmed = line.trim_start();
    let start = line.len() - trimmed.len();
    let end_rel = trimmed
        .find([' ', '\t'])
        .unwrap_or(trimmed.len());
    format!("{}{}{}", &line[..start], replacement, &trimmed[end_rel..])
}

/// 按 `\r\n` / `\r` / `\n` 拆行（不保留行尾换行符）。
fn split_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut cur));
            }
            '\n' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

/// 用 Windows 换行（CRLF）拼回文本，并保证以换行结尾（C# `WriteAtomic` 同样保证结尾换行）。
fn join_lines(lines: &[String]) -> String {
    let mut text = lines.join("\r\n");
    if !text.is_empty() {
        text.push_str("\r\n");
    }
    text
}

/// 判断某一行是否为「生效映射行」（非注释、首 token 是 `127.0.0.1`、且包含主机名 token）。
fn is_active_mapping_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let tokens = tokens_of(split_comment(line).0);
    tokens.len() >= 2
        && tokens[0].eq_ignore_ascii_case(LOOPBACK_IP)
        && tokens[1..]
            .iter()
            .any(|token| token.eq_ignore_ascii_case(HOST_NAME))
}

/// 根据完整文本计算映射状态。
/// 优先级：Active > WrongIp > Commented > Missing（C# 是「最后一条命中行生效」，这里更宽松）。
fn mapping_state_of_text(text: &str) -> MappingState {
    let lines = split_lines(text);
    scan_lines(&lines)
}

fn scan_lines(lines: &[String]) -> MappingState {
    let mut active = false;
    let mut wrong_ip = false;
    let mut commented = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            // 注释行：只有把注释符号当空白后再拆 token，才认为是一条「被注释掉的映射」
            let comment_tokens: Vec<&str> = trimmed
                .split([' ', '\t', '#'])
                .filter(|token| !token.is_empty())
                .collect();
            if comment_tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case(HOST_NAME))
            {
                commented = true;
            }
            continue;
        }
        let tokens = tokens_of(split_comment(line).0);
        if tokens.is_empty() || !contains_host_token(&tokens) {
            continue;
        }
        if tokens[0].eq_ignore_ascii_case(LOOPBACK_IP) && tokens.len() >= 2 {
            active = true;
        } else {
            wrong_ip = true;
        }
    }

    if active {
        MappingState::Active
    } else if wrong_ip {
        MappingState::WrongIp
    } else if commented {
        MappingState::Commented
    } else {
        MappingState::Missing
    }
}

/// 在行列表上确保存在 `127.0.0.1 local.id.seewo.com` 映射；返回是否发生修改。
///
/// 规则：
/// - 既有的非注释映射行若指向其它 IP，就地改成 `127.0.0.1`（保留该行其余内容）；
/// - 既有的正确映射行若缺少 `# SeewoAutoLogin` 标记，补上标记（C# 行为）；
/// - 完全没有映射行时追加一行（若最后一行非空先补一个空行）。
fn ensure_mapping_in_lines(lines: &mut Vec<String>) -> bool {
    let mut changed = false;

    for line in lines.iter_mut() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = tokens_of(split_comment(line).0);
        if tokens.is_empty() || !contains_host_token(&tokens) {
            continue;
        }
        if !tokens[0].eq_ignore_ascii_case(LOOPBACK_IP) {
            *line = replace_first_token(line, LOOPBACK_IP);
            changed = true;
        }
        if !contains_marker(line) {
            let base = line.trim_end().to_string();
            *line = format!("{base} {MARKER}");
            changed = true;
        }
    }

    let has_mapping = lines.iter().any(|line| is_active_mapping_line(line));
    if !has_mapping {
        if lines.len() == 1 && lines[0].trim().is_empty() {
            lines.clear();
        } else if let Some(last) = lines.last() {
            if !last.trim().is_empty() {
                lines.push(String::new());
            }
        }
        lines.push(format!("{LOOPBACK_IP} {HOST_NAME} {MARKER}"));
        changed = true;
    }

    changed
}

// ===========================================================================
// 编码处理
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostsEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Latin1,
}

/// 解码 hosts 字节并识别原始编码（C# `Decode`：BOM 优先 → 严格 UTF-8 → Latin-1）。
fn decode_hosts(bytes: &[u8]) -> (String, HostsEncoding) {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return (
            String::from_utf8_lossy(&bytes[3..]).into_owned(),
            HostsEncoding::Utf8Bom,
        );
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return (String::from_utf16_lossy(&units), HostsEncoding::Utf16Le);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_string(), HostsEncoding::Utf8),
        Err(_) => (
            bytes.iter().map(|&b| b as char).collect(),
            HostsEncoding::Latin1,
        ),
    }
}

/// 按原始编码重新编码（含对应 BOM）。
fn encode_text(text: &str, encoding: HostsEncoding) -> Vec<u8> {
    match encoding {
        HostsEncoding::Utf8 => text.as_bytes().to_vec(),
        HostsEncoding::Utf8Bom => {
            let mut out = vec![0xEF, 0xBB, 0xBF];
            out.extend_from_slice(text.as_bytes());
            out
        }
        HostsEncoding::Utf16Le => {
            let mut out = vec![0xFF, 0xFE];
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        }
        HostsEncoding::Latin1 => text
            .chars()
            .map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' })
            .collect(),
    }
}

// ===========================================================================
// 备份与写入
// ===========================================================================

fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// 备份一次（已存在备份不覆盖）；备份失败只告警不阻断（C# 同样吞掉备份异常）。
fn backup_once(path: &Path) {
    let backup = backup_path(path);
    if backup.exists() {
        return;
    }
    match fs::copy(path, &backup) {
        Ok(_) => logger::info(&format!("[hosts] 已备份原 hosts 文件：{}", backup.display())),
        Err(e) => logger::warn(&format!(
            "[hosts] 备份 hosts 文件失败（已忽略，继续写入）：{} - {e}",
            backup.display()
        )),
    }
}

/// 写临时文件后原子替换；替换失败时退回直接覆盖（C# `WriteAtomic` 的 Replace → Copy 回退）。
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = dir.join(TEMP_FILE_NAME);
    fs::write(&temp, bytes)?;
    match fs::rename(&temp, path) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            let write_result = fs::write(path, bytes);
            let _ = fs::remove_file(&temp);
            write_result.map_err(|write_err| {
                io::Error::new(
                    write_err.kind(),
                    format!("替换失败（{rename_err}），直接覆盖也失败（{write_err}）"),
                )
            })
        }
    }
}

// ===========================================================================
// 单测（纯行处理逻辑，不触碰系统 hosts；不实际运行）
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn 已存在正确映射时保持幂等() {
        let mut l = lines(&[
            "127.0.0.1 localhost",
            "127.0.0.1 local.id.seewo.com # SeewoAutoLogin",
        ]);
        assert_eq!(scan_lines(&l), MappingState::Active);
        assert!(!ensure_mapping_in_lines(&mut l));
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn 正确映射缺少标记时只补标记() {
        let mut l = lines(&["127.0.0.1\tlocal.id.seewo.com"]);
        assert_eq!(scan_lines(&l), MappingState::Active);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(l[0], "127.0.0.1\tlocal.id.seewo.com # SeewoAutoLogin");
        assert!(!ensure_mapping_in_lines(&mut l));
    }

    #[test]
    fn 错误映射就地修正为回环地址() {
        let mut l = lines(&[
            "127.0.0.1 localhost",
            "10.1.2.3 local.id.seewo.com # 旧映射",
            "::1 local.id.seewo.com",
        ]);
        assert_eq!(scan_lines(&l), MappingState::WrongIp);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(
            l[1],
            "127.0.0.1 local.id.seewo.com # 旧映射 # SeewoAutoLogin"
        );
        assert_eq!(l[2], "127.0.0.1 local.id.seewo.com # SeewoAutoLogin");
        assert_eq!(scan_lines(&l), MappingState::Active);
        assert!(!ensure_mapping_in_lines(&mut l));
    }

    #[test]
    fn 缺少映射时追加且保留原文() {
        let mut l = lines(&["127.0.0.1 localhost", "10.0.0.1 intranet.example"]);
        assert_eq!(scan_lines(&l), MappingState::Missing);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(
            l,
            lines(&[
                "127.0.0.1 localhost",
                "10.0.0.1 intranet.example",
                "",
                "127.0.0.1 local.id.seewo.com # SeewoAutoLogin",
            ])
        );
        assert!(!ensure_mapping_in_lines(&mut l));
    }

    #[test]
    fn 空文件直接写入映射行() {
        let mut l = lines(&[""]);
        assert_eq!(scan_lines(&l), MappingState::Missing);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(l, lines(&["127.0.0.1 local.id.seewo.com # SeewoAutoLogin"]));
    }

    #[test]
    fn 被注释的映射视为缺失并追加新行() {
        let mut l = lines(&["# 127.0.0.1 local.id.seewo.com"]);
        assert_eq!(scan_lines(&l), MappingState::Commented);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(
            l,
            lines(&[
                "# 127.0.0.1 local.id.seewo.com",
                "",
                "127.0.0.1 local.id.seewo.com # SeewoAutoLogin",
            ])
        );
    }

    #[test]
    fn 相似主机名不受影响() {
        let mut l = lines(&[
            "127.0.0.1 local.id.seewo.com.example",
            "127.0.0.1 mylocal.id.seewo.com",
            "127.0.0.1 other.local.id.seewo.com.local",
        ]);
        let original = l.clone();
        assert_eq!(scan_lines(&l), MappingState::Missing);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(&l[..original.len()], &original[..]);
        assert_eq!(l[original.len()], "");
        assert_eq!(
            l[original.len() + 1],
            "127.0.0.1 local.id.seewo.com # SeewoAutoLogin"
        );
    }

    #[test]
    fn 行内注释不影响行首_ip_判定() {
        let mut l = lines(&["127.0.0.1\tlocal.id.seewo.com\t# note"]);
        assert_eq!(scan_lines(&l), MappingState::Active);
        assert!(ensure_mapping_in_lines(&mut l));
        assert_eq!(
            l[0],
            "127.0.0.1\tlocal.id.seewo.com\t# note # SeewoAutoLogin"
        );
    }

    #[test]
    fn 行拆分兼容三种换行且拼接带_crlf_结尾() {
        assert_eq!(split_lines("a\r\nb\nc\rd"), lines(&["a", "b", "c", "d"]));
        assert_eq!(split_lines("a\r\n"), lines(&["a"]));
        assert_eq!(split_lines(""), lines(&[""]));
        assert_eq!(join_lines(&lines(&["a", "b"])), "a\r\nb\r\n");
    }

    #[test]
    fn 编码识别与往返一致() {
        let original = "127.0.0.1 localhost\r\n127.0.0.1 local.id.seewo.com # SeewoAutoLogin\r\n";

        let (utf8_text, utf8_enc) = decode_hosts(original.as_bytes());
        assert_eq!(utf8_enc, HostsEncoding::Utf8);
        assert_eq!(utf8_text, original);

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(original.as_bytes());
        let (bom_text, bom_enc) = decode_hosts(&bom);
        assert_eq!(bom_enc, HostsEncoding::Utf8Bom);
        assert_eq!(bom_text, original);
        assert_eq!(encode_text(&bom_text, bom_enc), bom);

        let mut utf16 = vec![0xFF, 0xFE];
        for unit in original.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let (u16_text, u16_enc) = decode_hosts(&utf16);
        assert_eq!(u16_enc, HostsEncoding::Utf16Le);
        assert_eq!(u16_text, original);
        assert_eq!(encode_text(&u16_text, u16_enc), utf16);

        // 非法的 UTF-8 字节按 Latin-1 保留（"127.0.0.1 é\r\n"，0xE9 不是合法 UTF-8）
        let latin: &[u8] = b"127.0.0.1 \xE9\r\n";
        let (latin_text, latin_enc) = decode_hosts(latin);
        assert_eq!(latin_enc, HostsEncoding::Latin1);
        assert_eq!(latin_text.chars().count(), 13);
        assert_eq!(encode_text(&latin_text, latin_enc), latin.to_vec());
    }

    #[test]
    fn 状态描述文案与_c_一致() {
        assert_eq!(MappingState::Active.describe(), "已映射到 127.0.0.1");
        assert_eq!(MappingState::Missing.describe(), "缺少映射");
        assert_eq!(MappingState::Commented.describe(), "映射被注释掉");
        assert_eq!(MappingState::WrongIp.describe(), "指向了其它 IP");
        assert_eq!(MappingState::Unreadable.describe(), "hosts 无法读取");
    }

    #[test]
    fn 备份路径后缀() {
        let p = Path::new(r"C:\Windows\System32\drivers\etc\hosts");
        assert_eq!(
            backup_path(p),
            PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts.seewoautologin.bak")
        );
    }
}
