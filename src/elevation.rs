//! 管理员权限检测与 UAC 提权重启（对应 C# `App.Elevation.cs` / `App.Startup.cs` EnsureAdministrator）。
//!
//! SSO 快捷登录需要写 hosts 映射与监听本地网关，均需要管理员权限；非管理员启动时用
//! `ShellExecuteW("runas")` 以 `--elevated` 重启自身，用户取消则以降级模式继续运行。

use std::ffi::c_void;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20; // TOKEN_INFORMATION_CLASS.TokenElevation
const SW_SHOWNORMAL: i32 = 1;

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: isize, desired_access: u32, token: *mut isize) -> i32;
    fn GetTokenInformation(
        token: isize,
        info_class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show_cmd: i32,
    ) -> isize;
}

/// 当前进程是否以管理员权限（已提升令牌）运行。
pub fn is_admin() -> bool {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevated as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

/// 以管理员身份（runas）重启当前程序，参数追加 `--elevated`。
/// 返回 true 表示已成功拉起提权进程（当前进程应当退出）。
pub fn try_elevate() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let file = wide(&exe.to_string_lossy());
    let operation = wide("runas");
    // 保留原有参数（例如 --minimized），并去掉旧的 --elevated 后追加一个
    let mut args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--elevated")
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a
            }
        })
        .collect();
    args.push("--elevated".to_string());
    let params = wide(&args.join(" "));
    let result = unsafe {
        ShellExecuteW(
            0,
            operation.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    result > 32
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 用系统默认程序打开 URL（关于页的 GitHub 链接）。
pub fn open_url(url: &str) -> bool {
    let operation = wide("open");
    let file = wide(url);
    let result = unsafe {
        ShellExecuteW(
            0,
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    result > 32
}
