//! 希沃（EasiNote）进程与主窗口定位。
//!
//! 与 C# 参考实现（`Services/SeewoLauncher.cs` / `SeewoOverlay.xaml.cs`）对应：
//! - 进程名匹配关键字 `EasiNote`（EasiNote.exe / EasiNote5.exe / EasiNote5C.exe 等）；
//! - 主窗口判定：顶层、可见、无 owner（与 C# `MainWindowHandle` 的语义一致）；
//! - `find_executable` 的查找顺序：运行中进程主模块 → 常见安装目录（深度 ≤ 2）→ 历史固定路径，
//!   多个候选时 `EasiNote5` 优先、路径更短优先（与 C# 版 SelectPreferred 等价）。
//!
//! 纯 Win32 FFI（kernel32 + user32），不依赖 UI 框架，可在任意线程调用。

use std::path::{Path, PathBuf};

/// 进程名匹配关键字（不区分大小写）。
pub const PROCESS_KEYWORD: &str = "EasiNote";

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const GW_OWNER: u32 = 4;
const GA_ROOT: u32 = 2;
/// 进程镜像路径缓冲区（UTF-16 单元数）
const IMAGE_PATH_CAPACITY: usize = 4096;

/// 一个希沃相关进程。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeewoProcess {
    /// 进程 ID
    pub pid: u32,
    /// 可执行文件名，如 `EasiNote.exe`
    pub exe_name: String,
    /// 可执行文件完整路径；受保护/提权而打不开进程时为 `None`
    pub exe_path: Option<PathBuf>,
    /// 该进程的主窗口句柄；没有可见主窗口时为 `None`
    pub main_window: Option<isize>,
}

impl SeewoProcess {
    /// 主窗口句柄的简写。
    pub fn hwnd(&self) -> Option<isize> {
        self.main_window
    }
}

/// 一个希沃主窗口及其所属进程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainWindow {
    pub hwnd: isize,
    pub pid: u32,
}

// ---------------------------------------------------------------------------
// 公开 API
// ---------------------------------------------------------------------------

/// 枚举当前所有希沃相关进程（按快照顺序）。
///
/// 不打开进程也能拿到 pid / exe 名；路径与主窗口在能拿到时才填。
pub fn list_processes() -> Vec<SeewoProcess> {
    let windows = main_windows();
    let mut result = Vec::new();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return result;
        }
        let _guard = SnapshotHandle(snapshot);

        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) == 0 {
            return result;
        }
        loop {
            let exe_name = wide_buffer_to_string(&entry.sz_exe_file);
            if is_seewo_name(&exe_name) {
                let pid = entry.th32_process_id;
                let main_window = windows.iter().find(|(p, _)| *p == pid).map(|(_, h)| *h);
                result.push(SeewoProcess {
                    pid,
                    exe_name,
                    exe_path: process_exe_path(pid),
                    main_window,
                });
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                break;
            }
        }
    }

    result
}

/// 找一个希沃进程：优先「带可见主窗口」的进程（C# 版直接取 `MainWindowHandle != 0` 的那个）。
pub fn find_process() -> Option<SeewoProcess> {
    let all = list_processes();
    if let Some(with_window) = all.iter().find(|p| p.main_window.is_some()) {
        return Some(with_window.clone());
    }
    all.into_iter().next()
}

/// 定位希沃主窗口（供 overlay 调用）。
pub fn find_main_window() -> Option<MainWindow> {
    for process in list_processes() {
        if let Some(hwnd) = process.main_window {
            return Some(MainWindow {
                hwnd,
                pid: process.pid,
            });
        }
    }
    None
}

/// 只找指定 pid 的主窗口（overlay 校验跟踪目标时用）。
pub fn find_main_window_for_pid(pid: u32) -> Option<isize> {
    main_windows()
        .into_iter()
        .find(|(p, _)| *p == pid)
        .map(|(_, hwnd)| hwnd)
}

/// 进程是否属于希沃（按可执行文件名判断；提权进程也能判断，因为回退到 Toolhelp 快照）。
///
/// 永远不把本进程算作希沃（我们自己的 exe 名是 `SeewoAutoLogin.exe`，不含 EasiNote，但防御一下）。
pub fn is_seewo_process(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    process_exe_name(pid)
        .as_deref()
        .is_some_and(is_seewo_name)
}

/// 进程可执行文件名（如 `EasiNote.exe`）；先走 `QueryFullProcessImageNameW`，失败回退 Toolhelp。
pub fn process_exe_name(pid: u32) -> Option<String> {
    if let Some(path) = process_exe_path(pid) {
        if let Some(name) = path.file_name() {
            return Some(name.to_string_lossy().into_owned());
        }
    }
    toolhelp_exe_name(pid)
}

/// 进程可执行文件完整路径。
///
/// 打不开进程（例如希沃以管理员身份运行、本程序不是管理员）时返回 `None`；
/// 需要「只判断是不是希沃」时用 [`process_exe_name`] / [`is_seewo_process`]。
pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let _guard = ProcessHandle(handle);

        let mut buf = vec![0u16; IMAGE_PATH_CAPACITY];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        if ok == 0 || size == 0 {
            return None;
        }
        let text = String::from_utf16_lossy(&buf[..size as usize]);
        if text.is_empty() {
            None
        } else {
            Some(PathBuf::from(text))
        }
    }
}

/// 找到希沃的安装可执行文件（用于「启动希沃」/定位路径）。
///
/// 顺序：运行中进程的镜像路径 → 常见安装目录扫描 → 历史固定路径。
/// 偏好 `EasiNote5`，其次路径更短；找不到返回 `None`。
pub fn find_executable() -> Option<PathBuf> {
    // 1) 运行中进程的主模块（必须真实存在）
    for process in list_processes() {
        if let Some(path) = process.exe_path {
            if path.is_file() {
                return Some(path);
            }
        }
    }

    // 2) 常见安装目录（ProgramFiles / ProgramFiles(x86) / LocalAppData 下的 Seewo）
    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in install_roots() {
        collect_easi_note_exes(&root, 2, &mut candidates);
    }

    // 3) 历史固定路径兜底
    for path in legacy_paths() {
        if path.is_file() {
            candidates.push(path);
        }
    }

    // 去重（同路径大小写不敏感）
    let mut unique: Vec<PathBuf> = Vec::new();
    for path in candidates {
        let key = normalize_path_key(&path);
        if !unique.iter().any(|p| normalize_path_key(p) == key) {
            unique.push(path);
        }
    }

    // EasiNote5 优先，其次路径更短
    unique.sort_by(|a, b| {
        let rank_a = if normalize_path_key(a).contains(concat!("easi", "note5")) {
            0u8
        } else {
            1u8
        };
        let rank_b = if normalize_path_key(b).contains(concat!("easi", "note5")) {
            0u8
        } else {
            1u8
        };
        rank_a
            .cmp(&rank_b)
            .then_with(|| a.as_os_str().len().cmp(&b.as_os_str().len()))
    });
    unique.into_iter().next()
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

/// 是否希沃可执行文件名（不区分大小写，含 `EasiNote` 即可；`SeewoAutoLogin.exe` 不匹配）。
fn is_seewo_name(exe_name: &str) -> bool {
    let lower = exe_name.to_ascii_lowercase();
    lower.ends_with(".exe") && lower.contains(concat!("easi", "note"))
}

/// 所有「有主窗口」的进程：`(pid, hwnd)`。
///
/// 判定 = IsWindow + IsWindowVisible + 无 owner + 是顶层窗口（GetAncestor(GA_ROOT) == 自身）。
/// 与 .NET `Process.MainWindowHandle` 的判定（顶层、可见、无 owner）一致。
fn main_windows() -> Vec<(u32, isize)> {
    let mut found: Vec<(u32, isize)> = Vec::new();
    unsafe {
        EnumWindows(
            Some(enum_main_window),
            &mut found as *mut Vec<(u32, isize)> as isize,
        );
    }
    found
}

type EnumWindowsProc = unsafe extern "system" fn(isize, isize) -> i32;

unsafe extern "system" fn enum_main_window(hwnd: isize, lparam: isize) -> i32 {
    if IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    if GetWindow(hwnd, GW_OWNER) != 0 {
        return 1;
    }
    if GetAncestor(hwnd, GA_ROOT) != hwnd {
        return 1;
    }
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 {
        let found = &mut *(lparam as *mut Vec<(u32, isize)>);
        found.push((pid, hwnd));
    }
    1 // 继续枚举
}

/// Toolhelp 快照里按 pid 查 exe 名（不打开进程，提权进程也能拿到）。
fn toolhelp_exe_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let _guard = SnapshotHandle(snapshot);

        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) == 0 {
            return None;
        }
        loop {
            if entry.th32_process_id == pid {
                return Some(wide_buffer_to_string(&entry.sz_exe_file));
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                break;
            }
        }
    }
    None
}

fn install_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();

    if let Some(program_files) = env_dir("ProgramFiles") {
        roots.push(program_files.join("Seewo"));
        // Program Files 下名字含 Seewo / EasiNote 的顶层目录（个别版本装在 Program Files\EasiNote5）
        if let Ok(entries) = std::fs::read_dir(&program_files) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.contains("seewo") || name.contains(concat!("easi", "note")) {
                    roots.push(path);
                }
            }
        }
    }
    if let Some(program_files_x86) = env_dir("ProgramFiles(x86)") {
        roots.push(program_files_x86.join("Seewo"));
    }
    if let Some(local_app_data) = env_dir("LOCALAPPDATA") {
        roots.push(local_app_data.join("Seewo"));
        roots.push(local_app_data.join("Programs").join("Seewo"));
    }

    roots.retain(|p| p.is_dir());
    roots
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

fn legacy_paths() -> [PathBuf; 4] {
    let program_files =
        env_dir("ProgramFiles").unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    let program_files_x86 =
        env_dir("ProgramFiles(x86)").unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    [
        program_files.join("Seewo").join("EasiNote5").join("EasiNote.exe"),
        program_files.join("Seewo").join("EasiNote").join("EasiNote.exe"),
        program_files_x86.join("Seewo").join("EasiNote5").join("EasiNote.exe"),
        program_files_x86.join("Seewo").join("EasiNote").join("EasiNote.exe"),
    ]
}

/// 在目录里递归找 `EasiNote*.exe`，最多下钻 `depth` 层。
fn collect_easi_note_exes(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if depth > 0 {
                subdirs.push(path);
            }
        } else if file_type.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower.starts_with(concat!("easi", "note")) && lower.ends_with(".exe") {
                    out.push(path);
                }
            }
        }
    }
    for subdir in subdirs {
        collect_easi_note_exes(&subdir, depth - 1, out);
    }
}

fn normalize_path_key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_lowercase()
}

fn wide_buffer_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 关闭进程句柄。
struct ProcessHandle(isize);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 关闭快照句柄。
struct SnapshotHandle(isize);

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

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
    sz_exe_file: [u16; 260], // MAX_PATH
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn QueryFullProcessImageNameW(
        process: isize,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn EnumWindows(callback: Option<EnumWindowsProc>, lparam: isize) -> i32;
    fn IsWindow(hwnd: isize) -> i32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn GetWindow(hwnd: isize, cmd: u32) -> isize;
    fn GetAncestor(hwnd: isize, flags: u32) -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seewo_name_matching() {
        assert!(is_seewo_name("EasiNote.exe"));
        assert!(is_seewo_name("EasiNote5.exe"));
        assert!(is_seewo_name("EasiNote5C.exe"));
        assert!(is_seewo_name("easInote.exe"));
        assert!(!is_seewo_name("SeewoAutoLogin.exe"));
        assert!(!is_seewo_name("EasiNote.exe.bak"));
        assert!(!is_seewo_name("notepad.exe"));
    }

    #[test]
    fn self_pid_is_never_seewo() {
        assert!(!is_seewo_process(std::process::id()));
        assert!(!is_seewo_process(0));
    }

    #[test]
    fn wide_buffer_stops_at_nul() {
        let buf = [b'E' as u16, b'a' as u16, 0, b'X' as u16];
        assert_eq!(wide_buffer_to_string(&buf), "Ea");
    }
}
