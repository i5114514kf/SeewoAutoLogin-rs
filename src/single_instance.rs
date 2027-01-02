//! 单实例运行：同名程序只保留一个主进程。
//!
//! - 命名互斥体（`Local\...`）检测是否已有实例在运行；
//! - 已有实例时，第二次启动只向它的命名事件发信号并退出，由主实例把主窗口显示出来；
//! - 开机自启（`--minimized`）的二次调用不弹窗，直接退出。

use std::ffi::c_void;

const MUTEX_NAME: &str = "Local\\SeewoAutoLogin-rs-SingleInstance";
const EVENT_NAME: &str = "Local\\SeewoAutoLogin-rs-ShowMainWindow";

const ERROR_ALREADY_EXISTS: u32 = 183;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const INFINITE: u32 = 0xFFFF_FFFF;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attrs: *mut c_void, initial_owner: i32, name: *const u16) -> isize;
    fn CreateEventW(
        attrs: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> isize;
    fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> isize;
    fn SetEvent(event: isize) -> i32;
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub enum Acquire {
    Primary(Primary),
    AlreadyRunning,
}

/// 已获得单实例锁的主进程句柄。Drop 时关闭句柄。
pub struct Primary {
    mutex: isize,
    event: isize,
}

// 内核句柄与线程无关，可在后台线程里等待事件。
unsafe impl Send for Primary {}
unsafe impl Sync for Primary {}

impl Drop for Primary {
    fn drop(&mut self) {
        unsafe {
            if self.event != 0 {
                CloseHandle(self.event);
                self.event = 0;
            }
            if self.mutex != 0 {
                CloseHandle(self.mutex);
                self.mutex = 0;
            }
        }
    }
}

impl Primary {
    /// 启动后台线程等待「显示主窗口」通知；每收到一次执行一次 `on_show`（调用线程不是 UI 线程）。
    pub fn spawn_show_listener(&self, on_show: impl Fn() + Send + 'static) {
        let event = self.event;
        if event == 0 {
            return;
        }
        std::thread::spawn(move || loop {
            let r = unsafe { WaitForSingleObject(event, INFINITE) };
            if r != 0 {
                break;
            }
            on_show();
        });
    }
}

/// 尝试成为唯一实例。
pub fn acquire() -> Acquire {
    let name = wide(MUTEX_NAME);
    let mutex = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if mutex == 0 {
        // 异常情况拿不到互斥体：不阻止启动，只尽力建事件。
        let ev_name = wide(EVENT_NAME);
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, ev_name.as_ptr()) };
        return Acquire::Primary(Primary { mutex: 0, event });
    }
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if already {
        unsafe { CloseHandle(mutex) };
        return Acquire::AlreadyRunning;
    }
    let ev_name = wide(EVENT_NAME);
    let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, ev_name.as_ptr()) };
    Acquire::Primary(Primary { mutex, event })
}

/// 第二次启动：通知已有实例显示主窗口，然后由调用方退出。
pub fn activate_existing() {
    let ev_name = wide(EVENT_NAME);
    let ev = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr()) };
    if ev != 0 {
        unsafe {
            SetEvent(ev);
            CloseHandle(ev);
        }
    }
}
