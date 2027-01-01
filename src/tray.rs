//! 系统托盘图标与右键菜单（Shell_NotifyIconW + 隐藏消息窗口）。
//!
//! 与 C# 参考实现（`Services/TrayIconService.cs`）对应：
//! - 左键单击 / 双击托盘图标 → [`TrayEvent::ShowWindow`]（打开主窗口 / 从托盘恢复）；
//! - 右键 → 弹出菜单：「打开主窗口」「显示悬浮窗」（可用 `show_overlay_item` 关掉）
//!   「退出程序」，选中项通过 [`TrayEvent`] 发给调用方；
//! - 提示文本（tooltip）仅在文本变化时才写回 Shell（避免无意义刷新，C# 版经验）；
//! - 气泡通知（balloon）用于手动操作反馈（[`Tray::notify`]）；
//! - 监听 `TaskbarCreated` 广播：资源管理器重启后自动重新添加图标。
//!
//! 线程模型：专用线程内创建隐藏的顶层窗口（**不能**是 `HWND_MESSAGE` 消息窗口——那样
//! 收不到 `TaskbarCreated` 广播）并跑 `GetMessage` 循环；`Tray` 句柄只做线程安全的
//! 状态更新 + `PostMessageW` 唤醒，不阻塞 UI 线程。退出时发送 `WM_CLOSE` → 销毁窗口
//! → `NIM_DELETE` → `PostQuitMessage`，并 `join` 线程。
//!
//! 纯 Win32 FFI（user32 + shell32 + kernel32），不引入额外 crate。

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

// ---- 消息 ----
const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_CONTEXTMENU: u32 = 0x007B;
const WM_NCCREATE: u32 = 0x0081;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONUP: u32 = 0x0205;

const WM_APP: u32 = 0x8000;
/// 托盘图标回调消息（Shell 发到隐藏窗口，wParam = 图标 id，lParam = 鼠标消息）
const TRAY_CALLBACK_MSG: u32 = WM_APP + 0x10;
/// 内部：刷新提示文本 / 图标 / 气泡
const WM_APP_UPDATE: u32 = WM_APP + 0x11;
const TRAY_ICON_ID: u32 = 1;

// ---- Shell_NotifyIcon ----
const NIM_ADD: u32 = 0;
const NIM_MODIFY: u32 = 1;
const NIM_DELETE: u32 = 2;
const NIF_MESSAGE: u32 = 0x0001;
const NIF_ICON: u32 = 0x0002;
const NIF_TIP: u32 = 0x0004;
const NIF_INFO: u32 = 0x0010;

// ---- 窗口 / 菜单 ----
const WS_POPUP: u32 = 0x8000_0000;
const GWLP_USERDATA: i32 = -21;
const IMAGE_ICON: u32 = 1;
const LR_LOADFROMFILE: u32 = 0x0010;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const IDI_APPLICATION: usize = 32512;

const MF_STRING: u32 = 0x0000;
const MF_SEPARATOR: u32 = 0x0800;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RIGHTBUTTON: u32 = 0x0002;

const MENU_SHOW: u32 = 1;
const MENU_OVERLAY: u32 = 2;
const MENU_EXIT: u32 = 3;

const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;

/// `szTip` 的最大字符（UTF-16 单元）数，不含结尾 NUL
const TIP_MAX_UNITS: usize = 127;
/// `szInfoTitle` 的最大字符数
const INFO_TITLE_MAX_UNITS: usize = 63;
/// `szInfo` 的最大字符数
const INFO_MAX_UNITS: usize = 255;

/// 托盘菜单 / 图标交互产生的事件（发给调用方的 `Receiver`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    /// 左键单击/双击图标，或菜单「打开主窗口」
    ShowWindow,
    /// 菜单「显示悬浮窗」
    ShowOverlay,
    /// 菜单「退出程序」
    Exit,
}

/// 气泡通知的图标类型；判别值与 `NIIF_INFO/WARNING/ERROR` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BalloonKind {
    Info = 1,
    Warning = 2,
    Error = 3,
}

/// 托盘初始化参数。
#[derive(Debug, Clone)]
pub struct TrayConfig {
    /// 托盘图标悬停提示（截断到 127 个 UTF-16 单元）
    pub tooltip: String,
    /// 图标文件路径（.ico）；`None` / 加载失败时退回系统默认应用程序图标
    pub icon_path: Option<PathBuf>,
    /// 是否在右键菜单里显示「显示悬浮窗」
    pub show_overlay_item: bool,
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            tooltip: "SeewoAutoLogin".to_string(),
            icon_path: None,
            show_overlay_item: true,
        }
    }
}

/// 托盘初始化 / 更新失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayError {
    /// 线程没能启动或没能就绪
    ThreadStart(String),
    /// `RegisterClassExW` 失败
    WindowClass(u32),
    /// `CreateWindowExW` 失败
    WindowCreate(u32),
    /// `Shell_NotifyIconW(NIM_ADD)` 失败（0 表示 Shell 未给出错误码）
    NotifyIcon(u32),
}

impl std::fmt::Display for TrayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ThreadStart(msg) => write!(f, "托盘线程启动失败: {msg}"),
            Self::WindowClass(code) => {
                write!(f, "RegisterClassExW 失败（Win32 错误 {code}）")
            }
            Self::WindowCreate(code) => {
                write!(f, "CreateWindowExW 失败（Win32 错误 {code}）")
            }
            Self::NotifyIcon(0) => write!(f, "Shell_NotifyIconW(NIM_ADD) 失败（无错误码）"),
            Self::NotifyIcon(code) => {
                write!(f, "Shell_NotifyIconW(NIM_ADD) 失败（Win32 错误 {code}）")
            }
        }
    }
}

impl std::error::Error for TrayError {}

// ---------------------------------------------------------------------------
// 句柄
// ---------------------------------------------------------------------------

/// 托盘图标句柄。`Drop` 自动调用 [`shutdown`](Self::shutdown)。
pub struct Tray {
    hwnd: isize,
    shared: Arc<Mutex<TrayShared>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Tray {
    /// 启动托盘线程并添加图标。
    ///
    /// 返回 `(Tray, Receiver<TrayEvent>)`：调用方在一个地方轮询/阻塞 `recv` 处理托盘事件，
    /// 或者用 `try_recv` 在 UI 定时器里取。
    pub fn spawn(config: TrayConfig) -> Result<(Tray, Receiver<TrayEvent>), TrayError> {
        let (event_tx, event_rx) = mpsc::channel::<TrayEvent>();
        let shared = Arc::new(Mutex::new(TrayShared {
            tooltip: config.tooltip.clone(),
            icon_request: None,
            balloon: None,
        }));

        let (ready_tx, ready_rx) = mpsc::channel::<Result<isize, TrayError>>();
        let thread_shared = Arc::clone(&shared);
        let join = thread::Builder::new()
            .name("seewo-tray".to_string())
            .spawn(move || tray_thread(config, event_tx, thread_shared, ready_tx))
            .map_err(|e| TrayError::ThreadStart(e.to_string()))?;

        let hwnd = match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(hwnd)) => hwnd,
            Ok(Err(e)) => {
                let _ = join.join();
                return Err(e);
            }
            Err(_) => {
                // 超时：线程可能卡在系统调用里；不 join（避免挂死界面），丢弃句柄让其自行结束
                return Err(TrayError::ThreadStart(
                    "托盘线程未能在 10 秒内就绪".to_string(),
                ));
            }
        };

        Ok((
            Tray {
                hwnd,
                shared,
                join: Mutex::new(Some(join)),
            },
            event_rx,
        ))
    }

    /// 托盘隐藏窗口的 HWND（很少需要）。
    pub fn hwnd(&self) -> isize {
        self.hwnd
    }

    /// 设置悬停提示文本。文本与当前一致时直接跳过（避免通知区无意义刷新）。
    pub fn set_tooltip(&self, text: &str) {
        {
            let mut shared = lock_shared(&self.shared);
            if shared.tooltip == text {
                return;
            }
            shared.tooltip = text.to_string();
        }
        self.post_update();
    }

    /// 从文件加载图标（.ico / .exe 内图标资源路径不支持，只走 `LR_LOADFROMFILE`）。
    /// 加载失败时退回系统默认图标。
    pub fn set_icon_file(&self, path: impl AsRef<Path>) {
        lock_shared(&self.shared).icon_request = Some(IconRequest::File(path.as_ref().to_path_buf()));
        self.post_update();
    }

    /// 回到系统默认应用程序图标。
    pub fn set_default_icon(&self) {
        lock_shared(&self.shared).icon_request = Some(IconRequest::Default);
        self.post_update();
    }

    /// 弹气泡通知。`message` 为空时忽略；连续调用时后一次覆盖前一次。
    pub fn notify(&self, title: &str, message: &str, kind: BalloonKind) {
        if message.is_empty() {
            return;
        }
        lock_shared(&self.shared).balloon = Some(Balloon {
            title: title.to_string(),
            message: message.to_string(),
            kind,
        });
        self.post_update();
    }

    /// 停止托盘：关闭隐藏窗口、`NIM_DELETE` 图标、结束线程。可重复调用。
    pub fn shutdown(&self) {
        unsafe {
            PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
        }
        let join = {
            let mut slot = self.join.lock().unwrap_or_else(|e| e.into_inner());
            slot.take()
        };
        if let Some(handle) = join {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    fn post_update(&self) {
        unsafe {
            PostMessageW(self.hwnd, WM_APP_UPDATE, 0, 0);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 线程共享状态
// ---------------------------------------------------------------------------

struct TrayShared {
    tooltip: String,
    /// 待应用的图标变更；`None` = 不改
    icon_request: Option<IconRequest>,
    /// 待弹出的气泡；取走即清空
    balloon: Option<Balloon>,
}

enum IconRequest {
    Default,
    File(PathBuf),
}

struct Balloon {
    title: String,
    message: String,
    kind: BalloonKind,
}

/// 托盘线程私有上下文；窗口过程经 `GWLP_USERDATA` 拿到它的裸指针。
struct TrayCtx {
    hwnd: isize,
    u_id: u32,
    callback_msg: u32,
    taskbar_created_msg: u32,
    events: Sender<TrayEvent>,
    shared: Arc<Mutex<TrayShared>>,
    show_overlay_item: bool,
    hicon: isize,
    /// `hicon` 是否为本进程加载、需要 `DestroyIcon` 的句柄
    hicon_owned: bool,
    /// 图标当前是否已成功添加到通知区
    added: bool,
    last_tooltip: String,
}

fn lock_shared(shared: &Mutex<TrayShared>) -> MutexGuard<'_, TrayShared> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// 托盘线程
// ---------------------------------------------------------------------------

fn tray_thread(
    config: TrayConfig,
    events: Sender<TrayEvent>,
    shared: Arc<Mutex<TrayShared>>,
    ready: Sender<Result<isize, TrayError>>,
) {
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class_name = wide("SeewoAutoLoginTrayHost");

    let wc = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        lpfn_wnd_proc: Some(tray_wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinstance,
        h_icon: 0,
        h_cursor: 0,
        h_br_background: 0,
        lpsz_menu_name: std::ptr::null(),
        lpsz_class_name: class_name.as_ptr(),
        h_icon_sm: 0,
    };
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        let code = unsafe { GetLastError() };
        if code != ERROR_CLASS_ALREADY_EXISTS {
            let _ = ready.send(Err(TrayError::WindowClass(code)));
            return;
        }
    }

    let taskbar_created_name = wide("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_created_name.as_ptr()) };

    let (hicon, hicon_owned) = unsafe {
        match &config.icon_path {
            Some(path) => match load_icon_file(path) {
                Some(handle) => (handle, true),
                None => load_default_icon(),
            },
            None => load_default_icon(),
        }
    };

    let mut ctx = Box::new(TrayCtx {
        hwnd: 0,
        u_id: TRAY_ICON_ID,
        callback_msg: TRAY_CALLBACK_MSG,
        taskbar_created_msg,
        events,
        shared,
        show_overlay_item: config.show_overlay_item,
        hicon,
        hicon_owned,
        added: false,
        last_tooltip: config.tooltip.clone(),
    });
    let ctx_ptr: *mut TrayCtx = &mut *ctx;

    let window_title = wide("SeewoAutoLogin Tray");
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            0,
            0,
            hinstance,
            ctx_ptr as *const c_void,
        )
    };
    if hwnd == 0 {
        let code = unsafe { GetLastError() };
        let _ = ready.send(Err(TrayError::WindowCreate(code)));
        unsafe { release_icon(&mut ctx) };
        return;
    }
    ctx.hwnd = hwnd;

    if let Err(code) = unsafe { add_icon(&mut ctx) } {
        let _ = ready.send(Err(TrayError::NotifyIcon(code)));
        unsafe {
            DestroyWindow(hwnd);
            release_icon(&mut ctx);
        }
        return;
    }

    let _ = ready.send(Ok(hwnd));

    let mut msg: Msg = unsafe { std::mem::zeroed() };
    loop {
        let r = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
        if r <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    // 消息循环结束后的兜底清理（正常情况下 WM_CLOSE 路径已删过图标）
    unsafe {
        remove_icon(&mut ctx);
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        release_icon(&mut ctx);
    }
}

// ---------------------------------------------------------------------------
// 窗口过程
// ---------------------------------------------------------------------------

unsafe extern "system" fn tray_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == WM_NCCREATE {
        let create = lparam as *const CreateStructW;
        if !create.is_null() {
            let ctx = (*create).lp_create_params;
            if !ctx.is_null() {
                set_window_long_ptr(hwnd, GWLP_USERDATA, ctx as isize);
            }
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let ctx_ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *mut TrayCtx;
    if ctx_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let taskbar_created_msg = (*ctx_ptr).taskbar_created_msg;
    if taskbar_created_msg != 0 && msg == taskbar_created_msg {
        // 资源管理器重启：旧图标注册已经失效，重新添加
        // 注意：这里只做短借用，后面没有会泵消息的调用
        let ctx = &mut *ctx_ptr;
        ctx.added = false;
        let _ = add_icon(ctx);
        return 0;
    }

    match msg {
        TRAY_CALLBACK_MSG => {
            // 未调用 NIM_SETVERSION：legacy 回调，wParam = 图标 id，lParam = 鼠标消息
            if wparam as u32 != (*ctx_ptr).u_id {
                return 0;
            }
            match lparam as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    let _ = (*ctx_ptr).events.send(TrayEvent::ShowWindow);
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(ctx_ptr),
                _ => {}
            }
            0
        }
        WM_APP_UPDATE => {
            apply_shared_update(&mut *ctx_ptr);
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            remove_icon(&mut *ctx_ptr);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// 弹出右键菜单。菜单是模态循环，期间窗口过程可能被重入，所以这里只持短借用的快照。
unsafe fn show_menu(ctx_ptr: *mut TrayCtx) {
    let (hwnd, events, show_overlay_item) = {
        let ctx = &*ctx_ptr;
        (ctx.hwnd, ctx.events.clone(), ctx.show_overlay_item)
    };

    let menu = CreatePopupMenu();
    if menu == 0 {
        return;
    }

    let show_text = wide("打开主窗口");
    AppendMenuW(menu, MF_STRING, MENU_SHOW as usize, show_text.as_ptr());
    if show_overlay_item {
        let overlay_text = wide("显示悬浮窗");
        AppendMenuW(menu, MF_STRING, MENU_OVERLAY as usize, overlay_text.as_ptr());
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    let exit_text = wide("退出程序");
    AppendMenuW(menu, MF_STRING, MENU_EXIT as usize, exit_text.as_ptr());

    let mut point = Point { x: 0, y: 0 };
    if GetCursorPos(&mut point) == 0 {
        point.x = 0;
        point.y = 0;
    }

    // 托盘菜单惯例：先置前台再弹，弹完 PostMessage(WM_NULL)，否则点空白处菜单不会消失
    SetForegroundWindow(hwnd);
    let command = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        point.x,
        point.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);

    match command as u32 {
        MENU_SHOW => {
            let _ = events.send(TrayEvent::ShowWindow);
        }
        MENU_OVERLAY => {
            let _ = events.send(TrayEvent::ShowOverlay);
        }
        MENU_EXIT => {
            let _ = events.send(TrayEvent::Exit);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 图标 / 提示 / 气泡
// ---------------------------------------------------------------------------

fn base_nid(ctx: &TrayCtx) -> NotifyIconDataW {
    let mut nid: NotifyIconDataW = unsafe { std::mem::zeroed() };
    nid.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
    nid.h_wnd = ctx.hwnd;
    nid.u_id = ctx.u_id;
    nid
}

unsafe fn add_icon(ctx: &mut TrayCtx) -> Result<(), u32> {
    let mut nid = base_nid(ctx);
    nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.u_callback_message = ctx.callback_msg;
    nid.h_icon = ctx.hicon;
    copy_wide(&mut nid.sz_tip, &ctx.last_tooltip, TIP_MAX_UNITS);
    if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
        return Err(GetLastError());
    }
    ctx.added = true;
    Ok(())
}

unsafe fn remove_icon(ctx: &mut TrayCtx) {
    if !ctx.added {
        return;
    }
    let nid = base_nid(ctx);
    Shell_NotifyIconW(NIM_DELETE, &nid);
    ctx.added = false;
}

unsafe fn release_icon(ctx: &mut TrayCtx) {
    if ctx.hicon_owned && ctx.hicon != 0 {
        DestroyIcon(ctx.hicon);
    }
    ctx.hicon = 0;
    ctx.hicon_owned = false;
}

/// 处理 `WM_APP_UPDATE`：应用 tooltip / 图标 / 气泡的最新状态。
unsafe fn apply_shared_update(ctx: &mut TrayCtx) {
    let (tooltip, icon_request, balloon) = {
        let mut shared = lock_shared(&ctx.shared);
        (
            shared.tooltip.clone(),
            shared.icon_request.take(),
            shared.balloon.take(),
        )
    };

    if let Some(request) = icon_request {
        let (new_icon, new_owned) = match request {
            IconRequest::File(path) => match load_icon_file(&path) {
                Some(handle) => (handle, true),
                None => load_default_icon(),
            },
            IconRequest::Default => load_default_icon(),
        };
        if new_icon != 0 {
            if ctx.added {
                let mut nid = base_nid(ctx);
                nid.u_flags = NIF_ICON;
                nid.h_icon = new_icon;
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
            // 旧的自有图标在替换完成后销毁；系统共享图标不销毁
            if ctx.hicon_owned && ctx.hicon != 0 && ctx.hicon != new_icon {
                DestroyIcon(ctx.hicon);
            }
            ctx.hicon = new_icon;
            ctx.hicon_owned = new_owned;
        }
    }

    if tooltip != ctx.last_tooltip {
        ctx.last_tooltip = tooltip;
        if ctx.added {
            let mut nid = base_nid(ctx);
            nid.u_flags = NIF_TIP;
            copy_wide(&mut nid.sz_tip, &ctx.last_tooltip, TIP_MAX_UNITS);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    if let Some(balloon) = balloon {
        if ctx.added {
            let mut nid = base_nid(ctx);
            nid.u_flags = NIF_INFO;
            copy_wide(&mut nid.sz_info_title, &balloon.title, INFO_TITLE_MAX_UNITS);
            copy_wide(&mut nid.sz_info, &balloon.message, INFO_MAX_UNITS);
            nid.dw_info_flags = balloon.kind as u32;
            nid.u_timeout_or_version = 5000;
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
}

/// 程序图标（优先用 exe 内嵌资源 ID 1，失败回退系统默认图标）。返回 `(hicon, owned=false)`：共享图标，不能 `DestroyIcon`。
unsafe fn load_default_icon() -> (isize, bool) {
    let module = GetModuleHandleW(std::ptr::null());
    let embedded = LoadIconW(module, 1 as *const u16);
    if embedded != 0 {
        return (embedded, false);
    }
    let handle = LoadIconW(0, IDI_APPLICATION as *const u16);
    (handle, false)
}

/// 从 .ico 文件加载小图标。返回的句柄归调用方（`DestroyIcon`）。
unsafe fn load_icon_file(path: &Path) -> Option<isize> {
    let text = path.to_string_lossy();
    if text.contains('\0') {
        return None;
    }
    let wide_path = wide(&text);
    let cx = GetSystemMetrics(SM_CXSMICON).max(16);
    let cy = GetSystemMetrics(SM_CYSMICON).max(16);
    let handle = LoadImageW(0, wide_path.as_ptr(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE);
    if handle == 0 {
        None
    } else {
        Some(handle)
    }
}

// ---------------------------------------------------------------------------
// 字符串 / 结构辅助
// ---------------------------------------------------------------------------

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 把 `text` 写进 `dst`（清零后用），最多写 `max_units` 个 UTF-16 单元，保留结尾 NUL。
fn copy_wide(dst: &mut [u16], text: &str, max_units: usize) {
    for slot in dst.iter_mut() {
        *slot = 0;
    }
    if dst.is_empty() {
        return;
    }
    let limit = max_units.min(dst.len() - 1);
    let mut written = 0usize;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if written + encoded.len() > limit {
            break;
        }
        dst[written..written + encoded.len()].copy_from_slice(encoded);
        written += encoded.len();
    }
}

#[cfg(target_pointer_width = "64")]
unsafe fn get_window_long_ptr(hwnd: isize, index: i32) -> isize {
    GetWindowLongPtrW(hwnd, index)
}

#[cfg(target_pointer_width = "32")]
unsafe fn get_window_long_ptr(hwnd: isize, index: i32) -> isize {
    GetWindowLongW(hwnd, index) as isize
}

#[cfg(target_pointer_width = "64")]
unsafe fn set_window_long_ptr(hwnd: isize, index: i32, value: isize) -> isize {
    SetWindowLongPtrW(hwnd, index, value)
}

#[cfg(target_pointer_width = "32")]
unsafe fn set_window_long_ptr(hwnd: isize, index: i32, value: isize) -> isize {
    SetWindowLongW(hwnd, index, value as i32) as isize
}

// ---------------------------------------------------------------------------
// 结构 / FFI
// ---------------------------------------------------------------------------

type WndProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;
type WndProcField = Option<WndProc>;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WndProcField,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    h_br_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

/// `NOTIFYICONDATAW`（Vista+，含 `hBalloonIcon` 的完整布局；`cbSize` 用 `size_of` 填入）。
#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    h_wnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    state: u32,
    state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: [u8; 16],
    h_balloon_icon: isize,
}

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
    h_instance: isize,
    h_menu: isize,
    hwnd_parent: isize,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
    l_private: u32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;

    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: isize,
        menu: isize,
        instance: isize,
        param: *const c_void,
    ) -> isize;

    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn PostQuitMessage(exit_code: i32);
    fn GetMessageW(msg: *mut Msg, hwnd: isize, filter_min: u32, filter_max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn RegisterWindowMessageW(name: *const u16) -> u32;
    fn IsWindow(hwnd: isize) -> i32;

    #[cfg(target_pointer_width = "64")]
    fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    #[cfg(target_pointer_width = "64")]
    fn SetWindowLongPtrW(hwnd: isize, index: i32, value: isize) -> isize;
    #[cfg(target_pointer_width = "32")]
    fn GetWindowLongW(hwnd: isize, index: i32) -> i32;
    #[cfg(target_pointer_width = "32")]
    fn SetWindowLongW(hwnd: isize, index: i32, value: i32) -> i32;

    fn LoadIconW(instance: isize, icon_name: *const u16) -> isize;
    fn LoadImageW(
        instance: isize,
        name: *const u16,
        image_type: u32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> isize;
    fn DestroyIcon(icon: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;

    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(menu: isize, flags: u32, id: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(
        menu: isize,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: isize,
        rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(menu: isize) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(module_name: *const u16) -> isize;
    fn GetLastError() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_wide_truncates_on_utf16_units_and_keeps_nul() {
        let mut dst = [0xFFFFu16; 8];
        copy_wide(&mut dst, "ab中文", 4); // a b 中 文 → 4 单元刚好放下
        assert_eq!(&dst[..4], &[b'a' as u16, b'b' as u16, 0x4E2D, 0x6587]);
        assert_eq!(dst[4], 0);
        assert!(dst[5..].iter().all(|&c| c == 0));

        let mut dst = [0xFFFFu16; 8];
        copy_wide(&mut dst, "ab中文", 3); // 只放得下 a b 中（3 单元），文 被截掉
        assert_eq!(&dst[..3], &[b'a' as u16, b'b' as u16, 0x4E2D]);
        assert_eq!(dst[3], 0);
    }

    #[test]
    fn copy_wide_never_writes_past_buffer() {
        let mut dst = [0xFFFFu16; 4];
        copy_wide(&mut dst, "abcdef", 127);
        assert_eq!(&dst[..3], &[b'a' as u16, b'b' as u16, b'c' as u16]);
        assert_eq!(dst[3], 0);
    }

    #[test]
    fn balloon_kind_matches_niif_values() {
        assert_eq!(BalloonKind::Info as u32, 1);
        assert_eq!(BalloonKind::Warning as u32, 2);
        assert_eq!(BalloonKind::Error as u32, 3);
    }
}
