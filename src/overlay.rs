//! 置顶悬浮窗跟随希沃窗口 —— **事件驱动**（SetWinEventHook），不做定时轮询。
//!
//! 本模块不创建窗口、不依赖任何 UI 框架：悬浮窗由 UI 层（Slint 或任意实现）创建，
//! 把它的 HWND 交给 [`Overlay`]；模块负责发现/跟踪希沃主窗口，并在希沃窗口
//! 移动 / 缩放 / 显示 / 隐藏 / 最小化 / 还原 / 销毁 以及前台切换时同步悬浮窗的
//! 显示状态、位置、尺寸与 z 序。
//!
//! 与 C# 参考实现（`SeewoOverlay.xaml.cs`）的对应关系：
//! - 位置：`x = 目标.Left + offset_x`，`y = 目标.Top + offset_y`（逻辑像素按 DPI 缩放）；
//! - 尺寸：`w = max(min_width, 目标宽/2 - offset_x)`，`h = min(max_height, 目标高 - offset_y)`；
//! - z 序：默认把悬浮窗插在希沃主窗口**之后**（`SetWindowPos(hwnd, seewo_hwnd, ...)`，
//!   即紧贴希沃上方，而不是全局 TopMost）；`ZOrder::TopMost` 可切回全局置顶；
//! - 只用 `WS_EX_NOACTIVATE`，不用 `SetParent`（不改变悬浮窗归属）；
//! - 窗口被最小化 / 隐藏 / 被虚拟桌面 cloaked 时自动隐藏悬浮窗。
//!
//! ## 线程模型
//! [`Overlay::start`] 起一条专用线程：先 `PeekMessage` 建立线程消息队列，再安装
//! `SetWinEventHook(..., WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)` 钩子，
//! 之后在该线程里跑 `GetMessage` 循环。WinEvent 回调运行在这条线程上，只做「过滤 +
//! `PostThreadMessageW`」，真正的同步在消息循环里做，不会在回调里重入。
//!
//! ## 与 Slint 的配合（由调用方负责，本模块不依赖 slint）
//! 1. 悬浮窗用 Slint 建好后，用 `raw-window-handle` 取出 `Win32` HWND（Slint 需要开启
//!    `raw-window-handle-06` feature），调用 [`Overlay::update_overlay_hwnd`]；
//! 2. 窗口刚创建时句柄可能还拿不到：可先用 `overlay_hwnd = 0` 启动本模块，句柄可用后再
//!    `update_overlay_hwnd`，模块会自动补做一次同步并显示；
//! 3. 用户关闭悬浮窗 → `update_status(OverlayStatus { dismissed: true, .. })` 隐藏它；
//!    重新展示 → 对应字段复位为 `dismissed: false`；
//! 4. 程序退出时 `stop()`（或 drop 本结构）会摘钩子、隐藏悬浮窗、结束线程。
//!
//! 纯 Win32 FFI（user32 + dwmapi），不引入额外 crate。

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

// 线程消息（WM_APP + n，避开 WM_USER 区，防止与控件通知混淆）
const WM_APP: u32 = 0x8000;
const WM_APP_SYNC: u32 = WM_APP + 1;
const WM_APP_REFRESH: u32 = WM_APP + 2;
const WM_APP_QUIT: u32 = WM_APP + 3;

// WinEvent 常量
const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
const EVENT_SYSTEM_MINIMIZESTART: u32 = 0x0016;
const EVENT_SYSTEM_MINIMIZEEND: u32 = 0x0017;
const EVENT_OBJECT_DESTROY: u32 = 0x8001;
const EVENT_OBJECT_SHOW: u32 = 0x8002;
const EVENT_OBJECT_HIDE: u32 = 0x8003;
const EVENT_OBJECT_LOCATIONCHANGE: u32 = 0x800B;
const EVENT_OBJECT_CLOAKED: u32 = 0x8017;
const EVENT_OBJECT_UNCLOAKED: u32 = 0x8018;

const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;

// 窗口常量
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOOLWINDOW: i32 = 0x0000_0080;
const WS_EX_NOACTIVATE: i32 = 0x0800_0000;
const SW_HIDE: i32 = 0;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const HWND_TOPMOST: isize = -1;
const GA_ROOT: u32 = 2;
const GW_OWNER: u32 = 4;

// DWM 属性
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;

// 全局单例（同一时刻只允许一个 Overlay；Windows 钩子回调只能通过静态量回传数据）
static ACTIVE: AtomicBool = AtomicBool::new(false);
static WAKE_TID: AtomicU32 = AtomicU32::new(0);
static WATCH_HWND: AtomicIsize = AtomicIsize::new(0);

// ---------------------------------------------------------------------------
// 公开类型
// ---------------------------------------------------------------------------

/// 悬浮窗几何参数，单位是 **96 DPI 下的逻辑像素**，运行时按希沃窗口所在显示器的 DPI 缩放。
///
/// 默认值与 C# 参考实现一致：`offset 24/16`、`min_width 180`、`max_height 540`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayMetrics {
    /// 距希沃窗口左边缘的水平偏移
    pub offset_x: i32,
    /// 距希沃窗口上边缘的垂直偏移
    pub offset_y: i32,
    /// 悬浮窗最小宽度
    pub min_width: i32,
    /// 悬浮窗最大高度
    pub max_height: i32,
}

impl Default for OverlayMetrics {
    fn default() -> Self {
        Self {
            offset_x: 24,
            offset_y: 16,
            min_width: 180,
            max_height: 540,
        }
    }
}

/// 悬浮窗相对希沃窗口的 z 序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZOrder {
    /// 默认：插在希沃主窗口之后（`SetWindowPos(overlay, seewo_hwnd, ...)`），
    /// 只保证在希沃之上，不抢占其他程序的置顶窗口——与 C# 参考实现一致。
    AfterTarget,
    /// 全局置顶（`HWND_TOPMOST`）。
    TopMost,
}

/// 悬浮窗的开关状态（主窗口/托盘通过它控制显隐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayStatus {
    /// 是否启用跟随（关掉后即使希沃可见也隐藏悬浮窗）
    pub enabled: bool,
    /// 用户是否已手动关掉悬浮窗（希沃重绘/切前台时不会自动弹回）
    pub dismissed: bool,
}

impl Default for OverlayStatus {
    fn default() -> Self {
        Self {
            enabled: true,
            dismissed: false,
        }
    }
}

/// 启动参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayConfig {
    /// 悬浮窗 HWND；还没创建/拿不到时填 0，之后用 [`Overlay::update_overlay_hwnd`] 补上。
    pub overlay_hwnd: isize,
    pub metrics: OverlayMetrics,
    pub z_order: ZOrder,
    pub status: OverlayStatus,
}

impl OverlayConfig {
    pub fn new(overlay_hwnd: isize) -> Self {
        Self {
            overlay_hwnd,
            metrics: OverlayMetrics::default(),
            z_order: ZOrder::AfterTarget,
            status: OverlayStatus::default(),
        }
    }
}

/// 模块错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayError {
    /// 已有 Overlay 在运行（全局单例）
    AlreadyRunning,
    /// `SetWinEventHook` 失败
    HookFailed { event: &'static str, code: u32 },
    /// 跟踪线程没能启动或没能就绪
    ThreadStart(String),
}

impl std::fmt::Display for OverlayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => write!(f, "悬浮窗跟踪已在运行"),
            Self::HookFailed { event, code } => {
                write!(f, "SetWinEventHook({event}) 失败（Win32 错误 {code}）")
            }
            Self::ThreadStart(msg) => write!(f, "悬浮窗跟踪线程启动失败: {msg}"),
        }
    }
}

impl std::error::Error for OverlayError {}

/// 状态快照（供主窗口/托盘显示用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlaySnapshot {
    pub enabled: bool,
    pub dismissed: bool,
    /// 当前跟踪的希沃主窗口；未找到时为 `None`
    pub target_hwnd: Option<isize>,
    /// 当前登记的悬浮窗 HWND（未登记为 0）
    pub overlay_hwnd: isize,
    /// 悬浮窗当前是否被本模块显示着
    pub visible: bool,
}

// ---------------------------------------------------------------------------
// 对外句柄
// ---------------------------------------------------------------------------

/// 悬浮窗跟随器。`Drop` 等价于 [`stop`](Self::stop)。
pub struct Overlay {
    shared: Arc<Shared>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Overlay {
    /// 启动跟踪线程。全局单例：已有实例时返回 [`OverlayError::AlreadyRunning`]。
    ///
    /// 启动时会先同步做一次发现：若希沃已在运行则立即开始跟踪；否则挂全局 SHOW 钩子等待
    /// 希沃主窗口出现（事件驱动，无轮询）。
    pub fn start(config: OverlayConfig) -> Result<Self, OverlayError> {
        if ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(OverlayError::AlreadyRunning);
        }

        let shared = Arc::new(Shared {
            ctl: Mutex::new(Control {
                status: config.status,
                metrics: config.metrics,
                overlay_hwnd: config.overlay_hwnd,
                target_hwnd: None,
                visible: false,
            }),
            z_order: config.z_order,
            thread_id: AtomicU32::new(0),
        });

        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), OverlayError>>();
        let thread_shared = Arc::clone(&shared);
        let join = match thread::Builder::new()
            .name("seewo-overlay".to_string())
            .spawn(move || tracker_main(thread_shared, ready_tx))
        {
            Ok(handle) => handle,
            Err(e) => {
                ACTIVE.store(false, Ordering::Release);
                return Err(OverlayError::ThreadStart(e.to_string()));
            }
        };

        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok(Self {
                shared,
                join: Mutex::new(Some(join)),
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                ACTIVE.store(false, Ordering::Release);
                Err(e)
            }
            Err(_) => {
                // 线程超时未就绪：尽量通知它退出；不在这里 join，避免界面线程被永久挂住
                let tid = shared.thread_id.load(Ordering::Acquire);
                if tid != 0 {
                    unsafe {
                        PostThreadMessageW(tid, WM_APP_QUIT, 0, 0);
                    }
                }
                Err(OverlayError::ThreadStart(
                    "跟踪线程未能在 10 秒内就绪".to_string(),
                ))
            }
        }
    }

    /// 更新开关状态（例如用户关掉悬浮窗 / 重新打开）。线程安全，可从任意线程调用。
    pub fn update_status(&self, status: OverlayStatus) {
        self.shared.lock_ctl().status = status;
        self.shared.wake();
    }

    /// 更新几何参数（逻辑像素）。
    pub fn update_metrics(&self, metrics: OverlayMetrics) {
        self.shared.lock_ctl().metrics = metrics;
        self.shared.wake();
    }

    /// 登记 / 更换悬浮窗 HWND。
    ///
    /// UI 层窗口创建后可调用；传 0 表示「悬浮窗当前不可用」，模块会停止显示它。
    /// 如果此前目标窗口已经在跟踪，本调用会立刻触发一次同步（显示并定位）。
    pub fn update_overlay_hwnd(&self, overlay_hwnd: isize) {
        self.shared.lock_ctl().overlay_hwnd = overlay_hwnd;
        self.shared.wake();
    }

    /// 强制重新同步一次（一般不需要：移动/缩放/显示/前台切换都由 WinEvent 触发）。
    pub fn refresh(&self) {
        self.shared.wake();
    }

    /// 当前开关状态。
    pub fn status(&self) -> OverlayStatus {
        self.shared.lock_ctl().status
    }

    /// 当前状态快照。
    pub fn snapshot(&self) -> OverlaySnapshot {
        let ctl = self.shared.lock_ctl();
        OverlaySnapshot {
            enabled: ctl.status.enabled,
            dismissed: ctl.status.dismissed,
            target_hwnd: ctl.target_hwnd,
            overlay_hwnd: ctl.overlay_hwnd,
            visible: ctl.visible,
        }
    }

    /// 停止跟踪：摘掉所有 WinEvent 钩子、隐藏悬浮窗（不销毁它，由 UI 层负责）、结束线程。
    /// 可重复调用。
    pub fn stop(&self) {
        let tid = self.shared.thread_id.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                PostThreadMessageW(tid, WM_APP_QUIT, 0, 0);
            }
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
}

impl Drop for Overlay {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// 共享状态
// ---------------------------------------------------------------------------

struct Control {
    status: OverlayStatus,
    metrics: OverlayMetrics,
    overlay_hwnd: isize,
    target_hwnd: Option<isize>,
    visible: bool,
}

struct Shared {
    ctl: Mutex<Control>,
    z_order: ZOrder,
    thread_id: AtomicU32,
}

impl Shared {
    fn lock_ctl(&self) -> MutexGuard<'_, Control> {
        self.ctl.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 唤醒跟踪线程做一次同步（PostThreadMessageW 只入队，不阻塞调用方）。
    fn wake(&self) {
        let tid = self.thread_id.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                PostThreadMessageW(tid, WM_APP_REFRESH, 0, 0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 跟踪线程
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Target {
    hwnd: isize,
}

struct Tracker {
    shared: Arc<Shared>,
    target: Option<Target>,
    /// 当前目标窗口的专属钩子
    tracking_hooks: Vec<isize>,
    /// 无目标期间的全局 SHOW 发现钩子（0 = 未安装）
    discovery_hook: isize,
}

fn tracker_main(shared: Arc<Shared>, ready: mpsc::Sender<Result<(), OverlayError>>) {
    let mut msg: Msg = unsafe { std::mem::zeroed() };
    // 先建立线程消息队列：PostThreadMessageW 与事件投递都依赖它存在
    unsafe {
        PeekMessageW(&mut msg, 0, 0, 0, 0);
    }
    let tid = unsafe { GetCurrentThreadId() };
    shared.thread_id.store(tid, Ordering::Release);
    WAKE_TID.store(tid, Ordering::Release);
    WATCH_HWND.store(0, Ordering::Release);

    let mut tracker = Tracker {
        shared: Arc::clone(&shared),
        target: None,
        tracking_hooks: Vec::new(),
        discovery_hook: 0,
    };

    if let Err(e) = tracker.initialize() {
        tracker.shutdown();
        let _ = ready.send(Err(e));
        return;
    }
    tracker.sync();
    let _ = ready.send(Ok(()));

    loop {
        let r = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
        if r <= 0 {
            break;
        }
        match msg.message {
            WM_APP_SYNC => tracker.handle_event(msg.w_param as u32, msg.l_param),
            WM_APP_REFRESH => tracker.sync(),
            WM_APP_QUIT => break,
            _ => {}
        }
    }

    tracker.shutdown();
}

impl Tracker {
    /// 启动时的第一次发现。
    fn initialize(&mut self) -> Result<(), OverlayError> {
        if let Some(window) = crate::seewo::find_main_window() {
            self.acquire(window.hwnd, window.pid)
        } else {
            self.start_discovery()
        }
    }

    /// 开始跟踪指定窗口：安装按 pid 过滤的专属钩子，再摘掉发现钩子。
    fn acquire(&mut self, hwnd: isize, pid: u32) -> Result<(), OverlayError> {
        let hooks = install_tracking_hooks(pid)?;
        // 先装新钩子，再摘发现钩子；队列里残留的旧 SHOW 事件会因 hwnd 不等于新目标而被忽略
        self.uninstall_discovery();
        self.tracking_hooks = hooks;
        self.target = Some(Target { hwnd });
        WATCH_HWND.store(hwnd, Ordering::Release);
        self.shared.lock_ctl().target_hwnd = Some(hwnd);
        self.sync();
        Ok(())
    }

    /// 目标窗口已销毁：清状态、隐藏悬浮窗、回到发现模式，并立即找一次现有窗口。
    fn target_lost(&mut self) {
        self.uninstall_tracking();
        self.target = None;
        WATCH_HWND.store(0, Ordering::Release);
        self.shared.lock_ctl().target_hwnd = None;
        self.hide_overlay();

        // 先挂发现钩子再扫描，消除「扫描时窗口还没建好、钩子又没挂上」的窗口期
        if self.discovery_hook == 0 {
            let _ = self.start_discovery();
        }
        if let Some(window) = crate::seewo::find_main_window() {
            if self.acquire(window.hwnd, window.pid).is_err() && self.discovery_hook == 0 {
                let _ = self.start_discovery();
            }
        }
    }

    /// 安装全局 SHOW 发现钩子（只订阅 EVENT_OBJECT_SHOW，全进程过滤）。
    fn start_discovery(&mut self) -> Result<(), OverlayError> {
        self.uninstall_discovery();
        WATCH_HWND.store(0, Ordering::Release);
        let hook = unsafe {
            SetWinEventHook(
                EVENT_OBJECT_SHOW,
                EVENT_OBJECT_SHOW,
                0,
                Some(win_event_proc),
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            )
        };
        if hook == 0 {
            let code = unsafe { GetLastError() };
            return Err(OverlayError::HookFailed {
                event: "EVENT_OBJECT_SHOW(discovery)",
                code,
            });
        }
        self.discovery_hook = hook;
        Ok(())
    }

    fn uninstall_discovery(&mut self) {
        if self.discovery_hook != 0 {
            unsafe {
                UnhookWinEvent(self.discovery_hook);
            }
            self.discovery_hook = 0;
        }
    }

    fn uninstall_tracking(&mut self) {
        for hook in self.tracking_hooks.drain(..) {
            unsafe {
                UnhookWinEvent(hook);
            }
        }
    }

    /// 处理一条事件（在跟踪线程的消息循环里执行，不在 WinEvent 回调里）。
    fn handle_event(&mut self, event: u32, hwnd: isize) {
        match self.target {
            None => {
                // 发现模式：只有「新出现的、像主窗口的、属于希沃进程的」窗口才接管
                if event != EVENT_OBJECT_SHOW
                    || hwnd == 0
                    || !is_candidate_window(hwnd)
                {
                    return;
                }
                let Some(pid) = window_pid(hwnd) else {
                    return;
                };
                if !crate::seewo::is_seewo_process(pid) {
                    return;
                }
                if self.acquire(hwnd, pid).is_err() && self.discovery_hook == 0 {
                    let _ = self.start_discovery();
                }
            }
            Some(target) => {
                if event == EVENT_SYSTEM_FOREGROUND {
                    // 其他程序抢前台时把悬浮窗压回希沃之上；希沃自己切到前台时也顺带校正
                    self.sync();
                    return;
                }
                if hwnd != target.hwnd {
                    return;
                }
                match event {
                    EVENT_OBJECT_DESTROY => self.target_lost(),
                    // 最小化开始的瞬间系统状态可能还没更新，直接先隐藏
                    EVENT_SYSTEM_MINIMIZESTART => self.hide_overlay(),
                    EVENT_OBJECT_LOCATIONCHANGE
                    | EVENT_OBJECT_SHOW
                    | EVENT_OBJECT_HIDE
                    | EVENT_OBJECT_CLOAKED
                    | EVENT_OBJECT_UNCLOAKED
                    | EVENT_SYSTEM_MINIMIZEEND => self.sync(),
                    _ => {}
                }
            }
        }
    }

    /// 把悬浮窗同步到目标窗口当前状态。
    fn sync(&mut self) {
        let Some(target) = self.target else {
            self.hide_overlay();
            return;
        };
        let target_hwnd = target.hwnd;
        if unsafe { IsWindow(target_hwnd) } == 0 {
            self.target_lost();
            return;
        }

        let (status, metrics, overlay) = {
            let ctl = self.shared.lock_ctl();
            (ctl.status, ctl.metrics, ctl.overlay_hwnd)
        };
        if overlay == 0 || unsafe { IsWindow(overlay) } == 0 {
            // 悬浮窗还没建好或已销毁：保持隐藏态，等 update_overlay_hwnd 再同步
            self.shared.lock_ctl().visible = false;
            return;
        }

        unsafe {
            apply_overlay_ex_styles(overlay);
        }

        let should_show = status.enabled
            && !status.dismissed
            && unsafe { IsWindowVisible(target_hwnd) != 0 && IsIconic(target_hwnd) == 0 }
            && !(unsafe { is_cloaked(target_hwnd) });
        if !should_show {
            self.hide_overlay();
            return;
        }

        let Some(rect) = (unsafe { window_frame_rect(target_hwnd) }) else {
            self.hide_overlay();
            return;
        };
        let (x, y, width, height) = layout_overlay(rect, metrics, target_hwnd);
        let insert_after = match self.shared.z_order {
            ZOrder::AfterTarget => target_hwnd,
            ZOrder::TopMost => HWND_TOPMOST,
        };
        let ok = unsafe {
            SetWindowPos(
                overlay,
                insert_after,
                x,
                y,
                width,
                height,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            )
        };
        self.shared.lock_ctl().visible = ok != 0;
    }

    /// 强制隐藏悬浮窗（悬浮窗不归本模块所有，只 ShowWindow(SW_HIDE)，不销毁）。
    fn hide_overlay(&mut self) {
        let overlay = {
            let mut ctl = self.shared.lock_ctl();
            ctl.visible = false;
            ctl.overlay_hwnd
        };
        if overlay != 0 && unsafe { IsWindow(overlay) } != 0 {
            unsafe {
                ShowWindow(overlay, SW_HIDE);
            }
        }
    }

    /// 线程退出前的清理：摘钩子、隐藏悬浮窗、清全局静态量、放开单例标志。
    fn shutdown(&mut self) {
        self.uninstall_tracking();
        self.uninstall_discovery();
        self.hide_overlay();
        {
            let mut ctl = self.shared.lock_ctl();
            ctl.target_hwnd = None;
            ctl.visible = false;
        }
        WATCH_HWND.store(0, Ordering::Release);
        WAKE_TID.store(0, Ordering::Release);
        self.shared.thread_id.store(0, Ordering::Release);
        ACTIVE.store(false, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// WinEvent 回调
// ---------------------------------------------------------------------------

type WinEventProc =
    unsafe extern "system" fn(isize, u32, isize, i32, i32, u32, u32);

/// 全局 WinEvent 回调（OUTOFCONTEXT：由系统在安装钩子的线程上以消息形式回调）。
///
/// **只做过滤 + PostThreadMessageW**：绝不在回调里做同步或调用可能触发重入的 API。
unsafe extern "system" fn win_event_proc(
    _hook: isize,
    event: u32,
    hwnd: isize,
    _id_object: i32,
    _id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    let tid = WAKE_TID.load(Ordering::Acquire);
    if tid == 0 {
        return;
    }
    let watch = WATCH_HWND.load(Ordering::Acquire);
    let relevant = if watch == 0 {
        // 发现模式只装了 SHOW 钩子
        event == EVENT_OBJECT_SHOW
    } else {
        match event {
            EVENT_OBJECT_LOCATIONCHANGE
            | EVENT_OBJECT_DESTROY
            | EVENT_OBJECT_SHOW
            | EVENT_OBJECT_HIDE
            | EVENT_OBJECT_CLOAKED
            | EVENT_OBJECT_UNCLOAKED
            | EVENT_SYSTEM_MINIMIZESTART
            | EVENT_SYSTEM_MINIMIZEEND => hwnd == watch,
            EVENT_SYSTEM_FOREGROUND => true,
            _ => false,
        }
    };
    if relevant {
        PostThreadMessageW(tid, WM_APP_SYNC, event as usize, hwnd);
    }
}

/// 给指定进程安装跟踪钩子；任何一条失败都会回滚已装的。
fn install_tracking_hooks(pid: u32) -> Result<Vec<isize>, OverlayError> {
    let flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;
    let spans: [(u32, u32, &'static str); 5] = [
        (
            EVENT_OBJECT_LOCATIONCHANGE,
            EVENT_OBJECT_LOCATIONCHANGE,
            "EVENT_OBJECT_LOCATIONCHANGE",
        ),
        (EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE, "EVENT_OBJECT_DESTROY..HIDE"),
        (
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            "EVENT_SYSTEM_FOREGROUND",
        ),
        (
            EVENT_SYSTEM_MINIMIZESTART,
            EVENT_SYSTEM_MINIMIZEEND,
            "EVENT_SYSTEM_MINIMIZESTART..END",
        ),
        (
            EVENT_OBJECT_CLOAKED,
            EVENT_OBJECT_UNCLOAKED,
            "EVENT_OBJECT_CLOAKED..UNCLOAKED",
        ),
    ];

    let mut hooks: Vec<isize> = Vec::with_capacity(spans.len());
    for (min_event, max_event, name) in spans {
        let hook = unsafe {
            SetWinEventHook(
                min_event,
                max_event,
                0,
                Some(win_event_proc),
                pid,
                0,
                flags,
            )
        };
        if hook == 0 {
            let code = unsafe { GetLastError() };
            for installed in hooks {
                unsafe {
                    UnhookWinEvent(installed);
                }
            }
            return Err(OverlayError::HookFailed { event: name, code });
        }
        hooks.push(hook);
    }
    Ok(hooks)
}

// ---------------------------------------------------------------------------
// 窗口辅助
// ---------------------------------------------------------------------------

/// 发现模式下的候选窗口：顶层、可见、无 owner。
fn is_candidate_window(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    unsafe {
        IsWindow(hwnd) != 0
            && IsWindowVisible(hwnd) != 0
            && GetWindow(hwnd, GW_OWNER) == 0
            && GetAncestor(hwnd, GA_ROOT) == hwnd
    }
}

fn window_pid(hwnd: isize) -> Option<u32> {
    let mut pid: u32 = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

/// 悬浮窗样式：不进任务栏（TOOLWINDOW）+ 不抢焦点/不激活（NOACTIVATE）。
/// 追加式设置，不覆盖 Slint/winit 自己设的其它 ex-style 位，可重复调用。
unsafe fn apply_overlay_ex_styles(overlay: isize) {
    let current = GetWindowLongW(overlay, GWL_EXSTYLE);
    let wanted = current | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
    if wanted != current {
        SetWindowLongW(overlay, GWL_EXSTYLE, wanted);
    }
}

/// 目标窗口的屏幕矩形（物理像素）：优先 DWM 扩展边框（去掉阴影），失败回退 GetWindowRect。
unsafe fn window_frame_rect(hwnd: isize) -> Option<Rect> {
    let mut rect: Rect = std::mem::zeroed();
    let hr = dwm_get_window_attribute(
        hwnd,
        DWMWA_EXTENDED_FRAME_BOUNDS,
        &mut rect as *mut Rect as *mut c_void,
        std::mem::size_of::<Rect>() as u32,
    );
    if hr >= 0 && rect.right > rect.left && rect.bottom > rect.top {
        return Some(rect);
    }
    if GetWindowRect(hwnd, &mut rect) != 0 {
        return Some(rect);
    }
    None
}

/// 窗口是否被虚拟桌面切换 / 挂起恢复 cloaked 隐藏（任务视图里的窗口仍然 visible 但不可见）。
unsafe fn is_cloaked(hwnd: isize) -> bool {
    let mut cloaked: u32 = 0;
    let hr = dwm_get_window_attribute(
        hwnd,
        DWMWA_CLOAKED,
        &mut cloaked as *mut u32 as *mut c_void,
        std::mem::size_of::<u32>() as u32,
    );
    hr >= 0 && cloaked != 0
}

type DwmGetWindowAttributeFn =
    unsafe extern "system" fn(hwnd: isize, attribute: u32, pv: *mut c_void, cb: u32) -> i32;

/// 动态加载 `dwmapi!DwmGetWindowAttribute`：不静态链接 dwmapi，DWM 不可用时返回失败，
/// 调用方回退到 `GetWindowRect` / 视为未 cloaked。
///
/// 只加载一次并缓存函数指针（dwmapi 由系统常驻，不卸载）。
fn dwm_get_window_attribute(hwnd: isize, attribute: u32, data: *mut c_void, size: u32) -> i32 {
    static ENTRY: OnceLock<Option<DwmGetWindowAttributeFn>> = OnceLock::new();
    let entry = ENTRY.get_or_init(|| unsafe {
        let module_name = wide("dwmapi.dll");
        let module = LoadLibraryW(module_name.as_ptr());
        if module == 0 {
            return None;
        }
        let proc = GetProcAddress(module, b"DwmGetWindowAttribute\0".as_ptr());
        if proc == 0 {
            return None;
        }
        // 仅在 GetProcAddress 成功后把 FARPROC 转成具体签名的函数指针
        Some(std::mem::transmute::<isize, DwmGetWindowAttributeFn>(proc))
    });
    match entry {
        Some(func) => unsafe { func(hwnd, attribute, data, size) },
        None => -1,
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 计算悬浮窗矩形（物理像素）。公式与 C# 参考实现一致，只是偏移/最小宽/最大高按 DPI 缩放。
fn layout_overlay(rect: Rect, metrics: OverlayMetrics, target_hwnd: isize) -> (i32, i32, i32, i32) {
    let scale = dpi_scale(target_hwnd);
    let px = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };

    let offset_x = px(metrics.offset_x);
    let offset_y = px(metrics.offset_y);
    let min_width = px(metrics.min_width);
    let max_height = px(metrics.max_height);

    let target_width = rect.right - rect.left;
    let target_height = rect.bottom - rect.top;

    let x = rect.left + offset_x;
    let y = rect.top + offset_y;
    let width = min_width.max(target_width / 2 - offset_x);
    let height = max_height.min(target_height - offset_y).max(1);
    (x, y, width, height)
}

/// 目标窗口所在显示器的 DPI 缩放（96 DPI = 1.0）；取不到时按 1.0。
fn dpi_scale(hwnd: isize) -> f32 {
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 {
        1.0
    } else {
        dpi as f32 / 96.0
    }
}

// ---------------------------------------------------------------------------
// 结构 / FFI
// ---------------------------------------------------------------------------

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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

#[link(name = "user32")]
extern "system" {
    fn SetWinEventHook(
        event_min: u32,
        event_max: u32,
        hmod_win_event_proc: isize,
        pfn_win_event_proc: Option<WinEventProc>,
        id_process: u32,
        id_thread: u32,
        flags: u32,
    ) -> isize;

    fn UnhookWinEvent(hook: isize) -> i32;

    fn PostThreadMessageW(thread_id: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: isize, filter_min: u32, filter_max: u32) -> i32;
    fn PeekMessageW(
        msg: *mut Msg,
        hwnd: isize,
        filter_min: u32,
        filter_max: u32,
        remove: u32,
    ) -> i32;

    fn IsWindow(hwnd: isize) -> i32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn GetWindowRect(hwnd: isize, rect: *mut Rect) -> i32;
    fn GetWindowLongW(hwnd: isize, index: i32) -> i32;
    fn SetWindowLongW(hwnd: isize, index: i32, value: i32) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn GetAncestor(hwnd: isize, flags: u32) -> isize;
    fn GetWindow(hwnd: isize, cmd: u32) -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
    fn LoadLibraryW(module_name: *const u16) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> isize;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, width: i32, height: i32) -> Rect {
        Rect {
            left,
            top,
            right: left + width,
            bottom: top + height,
        }
    }

    #[test]
    fn layout_matches_csharp_formula_at_96_dpi() {
        // 目标窗口 1920x1080 位于 (0,0)，默认参数：x=24,y=16,w=max(180,960-24)=936,h=min(540,1080-16)=540
        let (x, y, w, h) = layout_overlay(rect(0, 0, 1920, 1080), OverlayMetrics::default(), 0);
        assert_eq!((x, y, w, h), (24, 16, 936, 540));
    }

    #[test]
    fn layout_clamps_to_min_width_and_keeps_positive_height() {
        // 目标窗口很小：宽度落到 min_width，高度不小于 1
        let (x, y, w, h) = layout_overlay(rect(100, 200, 300, 20), OverlayMetrics::default(), 0);
        assert_eq!(x, 124);
        assert_eq!(y, 216);
        assert_eq!(w, 180);
        assert_eq!(h, 4); // 20 - 16
    }

    #[test]
    fn layout_height_never_zero() {
        let (_, _, _, h) = layout_overlay(rect(0, 0, 800, 10), OverlayMetrics::default(), 0);
        assert_eq!(h, 1);
    }
}
