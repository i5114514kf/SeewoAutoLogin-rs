//! 开机自启：优先「计划任务（登录触发 + 最高权限，开机免 UAC）」，非管理员时回退到
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（对应 C# `Services/AutoStartService.cs`）。
//!
//! - 启动项值名 / 任务名固定为 `SeewoAutoLogin`，默认命令行与 C# 版一致：`"<exe>" --minimized`；
//! - schtasks 只用于创建/删除/查询存在性，不解析其文本输出（输出编码随系统区域变化）；
//! - 读取计划任务命令行走任务文件 `%SystemRoot%\System32\Tasks\SeewoAutoLogin`。
//!
//! 只用 Win32 FFI（advapi32）+ `schtasks.exe`，不引入额外 crate。

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// 启动项值名 / 计划任务名
pub const VALUE_NAME: &str = "SeewoAutoLogin";
/// 计划任务名（与 C# 版一致）
pub const TASK_NAME: &str = "SeewoAutoLogin";
/// 开机自启默认参数：启动后隐藏到托盘（与 C# 版一致）
pub const DEFAULT_ARGS: &str = "--minimized";

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// 自启操作失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartError {
    /// 取不到当前 exe 路径
    CurrentExe(String),
    /// 命令行里含 NUL，无法写入注册表
    InvalidCommand,
    /// Win32 注册表 API 失败；`operation` 为 API 名，`code` 为 Win32 错误码
    Win32 { operation: &'static str, code: u32 },
}

impl fmt::Display for AutostartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CurrentExe(msg) => write!(f, "取当前程序路径失败: {msg}"),
            Self::InvalidCommand => write!(f, "启动命令行包含非法字符（NUL）"),
            Self::Win32 { operation, code } => {
                let io = std::io::Error::from_raw_os_error(*code as i32);
                write!(f, "{operation} 失败（Win32 错误 {code}: {io}）")
            }
        }
    }
}

impl std::error::Error for AutostartError {}

// ---------------------------------------------------------------------------
// 公开 API
// ---------------------------------------------------------------------------

/// 当前可执行文件路径（去掉 `\\?\` 前缀，保证写进注册表的路径可读、可比较）。
pub fn current_exe() -> Result<PathBuf, AutostartError> {
    let path = std::env::current_exe().map_err(|e| AutostartError::CurrentExe(e.to_string()))?;
    Ok(strip_verbatim_prefix(path))
}

/// 构造要写进 Run 项的命令行：`"<exe>" <args>`；`args` 为空时只有带引号的路径。
pub fn command_line_for(exe: &Path, args: &str) -> String {
    let exe = exe.to_string_lossy();
    let args = args.trim();
    if args.is_empty() {
        format!("\"{exe}\"")
    } else {
        format!("\"{exe}\" {args}")
    }
}

/// 读取 Run 项里当前写入的命令行；值不存在或读取失败返回 `None`。
pub fn read_command() -> Option<String> {
    read_raw().ok().flatten()
}

/// 计划任务 `SeewoAutoLogin` 是否存在。
pub fn task_exists() -> bool {
    run_schtasks(&["/Query", "/TN", TASK_NAME])
}

/// 当前生效的自启方式：`task` / `registry` / `none`（与 C# `CurrentMode()` 一致）。
pub fn current_mode() -> &'static str {
    if task_exists() {
        "task"
    } else if matches!(read_command(), Some(cmd) if !cmd.trim().is_empty()) {
        "registry"
    } else {
        "none"
    }
}

/// 自启状态描述文案（与 C# `DescribeState()` 一致）。
pub fn describe_state() -> &'static str {
    match current_mode() {
        "task" => "已启用（计划任务·最高权限，开机免 UAC）",
        "registry" => "已启用（注册表启动项，开机需要授权）",
        _ => "未启用",
    }
}

/// 是否已启用开机自启（计划任务存在，或 Run 项里存在非空的 `SeewoAutoLogin` 值）。
pub fn is_enabled() -> bool {
    task_exists() || matches!(read_command(), Some(cmd) if !cmd.trim().is_empty())
}

/// 当前启动项是否存在，并且指向「本程序当前所在的可执行文件」。
///
/// 与 C# `AutoStartService.IsEnabledForCurrentPath` 等价：程序换目录（开发版 ↔ 安装版）后
/// 旧启动项会指向不存在的文件，此时返回 `false`，调用方应重新 [`enable`]。
/// 取不到当前 exe 时保守地退回 [`is_enabled`]。
pub fn is_enabled_for_current_exe() -> bool {
    let Ok(exe) = current_exe() else {
        return is_enabled();
    };
    if task_exists() {
        return match read_task_command_line() {
            Some(cmd) => command_targets_exe(&cmd, &exe),
            // 读不到任务定义：宁可漏修一次，也不要每轮重建（与 C# 一致）
            None => true,
        };
    }
    match read_command() {
        Some(cmd) => command_targets_exe(&cmd, &exe),
        None => false,
    }
}

/// 启用开机自启：管理员优先创建最高权限计划任务，失败回退 HKCU Run。
pub fn enable() -> Result<(), AutostartError> {
    // 1) 计划任务（需要管理员）
    if crate::elevation::is_admin() {
        if let Ok(exe) = current_exe() {
            let tr = command_line_for(&exe, DEFAULT_ARGS);
            let created = run_schtasks(&[
                "/Create", "/TN", TASK_NAME, "/TR", &tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
            ]);
            if created && task_exists() {
                let _ = disable_registry_only();
                return Ok(());
            }
        }
    }
    // 2) 回退：注册表启动项
    enable_with_args(DEFAULT_ARGS)
}

/// 启用开机自启并附带自定义参数（仅注册表启动项；例如 `--minimized --autostart`）。
pub fn enable_with_args(args: &str) -> Result<(), AutostartError> {
    let exe = current_exe()?;
    enable_command(&command_line_for(&exe, args))
}

/// 直接写入完整命令行（原样保存，不再补引号）。
pub fn enable_command(command: &str) -> Result<(), AutostartError> {
    if command.contains('\0') {
        return Err(AutostartError::InvalidCommand);
    }

    let sub_key = wide(RUN_KEY_PATH);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_READ | KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(AutostartError::Win32 {
            operation: "RegCreateKeyExW",
            code: rc as u32,
        });
    }
    let key = RegKey(hkey);

    let name = wide(VALUE_NAME);
    let data = wide(command); // 以 NUL 结尾的 UTF-16
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            (data.len() * std::mem::size_of::<u16>()) as u32,
        )
    };
    if rc != 0 {
        return Err(AutostartError::Win32 {
            operation: "RegSetValueExW",
            code: rc as u32,
        });
    }
    Ok(())
}

/// 关闭开机自启：计划任务与注册表启动项一并清理（与 C# `Disable` 一致）。
pub fn disable() -> Result<(), AutostartError> {
    let mut task_error = None;
    if task_exists() && !run_schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]) && task_exists() {
        task_error = Some("删除计划任务失败（可能需要管理员权限）");
    }
    let registry_result = disable_registry_only();
    if let Some(msg) = task_error {
        return Err(AutostartError::Win32 {
            operation: msg,
            code: 0,
        });
    }
    registry_result
}

/// 只删除注册表 Run 项里的 `SeewoAutoLogin` 值（值不存在视为成功，幂等）。
fn disable_registry_only() -> Result<(), AutostartError> {
    let key = match open_run_key(KEY_SET_VALUE) {
        Ok(key) => key,
        Err(ERROR_FILE_NOT_FOUND) => return Ok(()),
        Err(code) => {
            return Err(AutostartError::Win32 {
                operation: "RegOpenKeyExW",
                code,
            })
        }
    };

    let name = wide(VALUE_NAME);
    let rc = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    if rc == 0 || rc as u32 == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(AutostartError::Win32 {
            operation: "RegDeleteValueW",
            code: rc as u32,
        })
    }
}

// ---------------------------------------------------------------------------
// 计划任务（schtasks + 任务文件）
// ---------------------------------------------------------------------------

/// 运行 schtasks，只看退出码（输出编码随系统区域变化，不解析）。
fn run_schtasks(args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new("schtasks.exe")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// 读取计划任务里实际执行的命令行（任务文件 `%SystemRoot%\System32\Tasks\SeewoAutoLogin`）。
fn read_task_command_line() -> Option<String> {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let path = windows.join("System32").join("Tasks").join(TASK_NAME);
    let bytes = std::fs::read(path).ok()?;
    let text = decode_task_xml(&bytes);
    let command = extract_element(&text, "Command").unwrap_or_default();
    if command.is_empty() {
        return None;
    }
    let arguments = extract_element(&text, "Arguments").unwrap_or_default();
    let line = format!("{command} {arguments}").trim().to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

/// 任务文件通常是 UTF-16LE 带 BOM，但也可能是 UTF-8 或无 BOM 的 UTF-16LE。
fn decode_task_xml(bytes: &[u8]) -> String {
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // 无 BOM：纯 ASCII 内容按 UTF-16 存时，奇数位几乎全是 0x00
    let limit = bytes.len().min(64);
    let mut zeros = 0usize;
    let mut odd = 1usize;
    while odd < limit {
        if bytes[odd] == 0 {
            zeros += 1;
        }
        odd += 2;
    }
    if zeros * 2 >= limit / 2 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn extract_element(xml: &str, name: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}>", name.to_ascii_lowercase());
    let close = format!("</{}>", name.to_ascii_lowercase());
    let start = lower.find(&open)? + open.len();
    let end = lower[start..].find(&close)? + start;
    Some(xml_unescape(xml[start..end].trim()))
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// 判断一条启动命令行是否指向 `exe`。
///
/// 只比较命令行里的可执行文件部分（引号内，或第一个 `.exe` 之前），忽略参数、引号、
/// 正反斜杠差异与大小写——与 C# 版「去掉引号后找 exe 路径」的判定等价，但不会把
/// 参数里恰好出现的同名字符串误判成可执行文件。
pub fn command_targets_exe(command: &str, exe: &Path) -> bool {
    let command = command.trim();
    if command.is_empty() {
        return false;
    }
    let raw_target: &str = if let Some(rest) = command.strip_prefix('"') {
        match rest.find('"') {
            Some(end) => &rest[..end],
            None => rest,
        }
    } else if let Some(end) = find_exe_end(command) {
        &command[..end]
    } else {
        command
    };
    let lhs = normalize_for_compare(raw_target);
    let rhs = normalize_for_compare(&exe.to_string_lossy());
    !rhs.is_empty() && lhs == rhs
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

/// 持有 HKEY，离开作用域自动关闭。
struct RegKey(isize);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn open_run_key(access: u32) -> Result<RegKey, u32> {
    let sub_key = wide(RUN_KEY_PATH);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            access,
            &mut hkey,
        )
    };
    if rc == 0 {
        Ok(RegKey(hkey))
    } else {
        Err(rc as u32)
    }
}

/// 读取 `SeewoAutoLogin` 的字符串值；不存在返回 `Ok(None)`，其他失败返回错误码。
fn read_raw() -> Result<Option<String>, u32> {
    let key = match open_run_key(KEY_QUERY_VALUE) {
        Ok(key) => key,
        Err(ERROR_FILE_NOT_FOUND) => return Ok(None),
        Err(code) => return Err(code),
    };

    let name = wide(VALUE_NAME);
    let mut value_type: u32 = 0;
    let mut size: u32 = 0; // 字节数
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc as u32 == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 {
        return Err(rc as u32);
    }
    if size == 0 {
        return Ok(Some(String::new()));
    }

    // size 是字节数；多留 1 个 u16 作为 NUL 保护
    let mut buf: Vec<u16> = vec![0u16; (size as usize + 1) / 2 + 1];
    let mut got = size;
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr() as *mut u8,
            &mut got,
        )
    };
    if rc != 0 {
        return Err(rc as u32);
    }
    if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
        return Ok(None);
    }

    let units = ((got as usize).min(buf.len() * 2)) / 2;
    let slice = &buf[..units];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Ok(Some(String::from_utf16_lossy(&slice[..end])))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    if let Some(text) = path.to_str() {
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            // 只处理 \\?\C:\... 形式（\\?\UNC\... 保持原样）
            let bytes = rest.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

fn normalize_for_compare(text: &str) -> String {
    text.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_lowercase()
}

fn find_exe_end(command: &str) -> Option<usize> {
    let lower = command.to_ascii_lowercase();
    lower.find(".exe").map(|idx| idx + 4)
}

// ---------------------------------------------------------------------------
// FFI（advapi32）
// ---------------------------------------------------------------------------

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        hkey: isize,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        options: u32,
        sam_desired: u32,
        lp_security_attributes: *const std::ffi::c_void,
        phk_result: *mut isize,
        lpdw_disposition: *mut u32,
    ) -> i32;

    fn RegOpenKeyExW(
        hkey: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;

    fn RegSetValueExW(
        hkey: isize,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;

    fn RegQueryValueExW(
        hkey: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;

    fn RegDeleteValueW(hkey: isize, lp_value_name: *const u16) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_quotes_path_and_appends_args() {
        let exe = Path::new(r"C:\Program Files\SeewoAutoLogin\SeewoAutoLogin.exe");
        assert_eq!(
            command_line_for(exe, "--minimized"),
            r#""C:\Program Files\SeewoAutoLogin\SeewoAutoLogin.exe" --minimized"#
        );
        assert_eq!(
            command_line_for(exe, "  "),
            r#""C:\Program Files\SeewoAutoLogin\SeewoAutoLogin.exe""#
        );
    }

    #[test]
    fn command_targets_matches_only_the_executable_part() {
        let exe = Path::new(r"C:\Tool\SeewoAutoLogin.exe");
        assert!(command_targets_exe(
            r#""C:\Tool\SeewoAutoLogin.exe" --minimized"#,
            exe
        ));
        assert!(command_targets_exe(
            r"c:\tool\seewoautologin.exe --minimized",
            exe
        ));
        assert!(command_targets_exe(
            r#""C:/Tool/SeewoAutoLogin.exe""#,
            exe
        ));
        // 参数里出现同名路径不算
        assert!(!command_targets_exe(
            r#""C:\Other\App.exe" --open C:\Tool\SeewoAutoLogin.exe"#,
            exe
        ));
        // 同名但不同目录不算
        assert!(!command_targets_exe(
            r#""C:\Old\SeewoAutoLogin.exe" --minimized"#,
            exe
        ));
    }

    #[test]
    fn is_enabled_does_not_flag_empty_value() {
        // 只验证纯逻辑，不碰注册表
        fn enabled_for(cmd: Option<&str>) -> bool {
            matches!(cmd, Some(s) if !s.trim().is_empty())
        }
        assert!(!enabled_for(None));
        assert!(!enabled_for(Some("")));
        assert!(!enabled_for(Some("   ")));
        assert!(enabled_for(Some(r#""C:\x.exe" --minimized"#)));
    }
}
