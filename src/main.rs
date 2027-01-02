#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auth;
mod autostart;
mod cloud;
mod config;
mod dpapi;
mod elevation;
mod hosts;
mod keepalive;
mod logger;
mod overlay;
mod qr;
mod seewo;
mod single_instance;
mod sso;
mod sso_server;
mod tray;

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::{ComponentHandle, Model, ModelRc, Timer, TimerMode, VecModel};

/// 取 Slint 窗口的 Win32 HWND（需窗口已 show 并跑过事件循环）。
fn window_hwnd(window: &slint::Window) -> Option<isize> {
    let wh = window.window_handle();
    let handle = wh.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get() as isize),
        _ => None,
    }
}

fn hwnd_of(ui: &MainWindow) -> Option<isize> {
    window_hwnd(ui.window())
}

/// 把主窗口从隐藏（托盘）/最小化状态恢复并拉到前台。
/// 单实例第二次启动通知、托盘「显示主窗口」共用。
fn show_main_window(ui: &MainWindow) {
    let _ = ui.show();
    ui.window().set_minimized(false);
    if let Some(hwnd) = hwnd_of(ui) {
        #[link(name = "user32")]
        extern "system" {
            fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
            fn SetForegroundWindow(hwnd: isize) -> i32;
        }
        unsafe {
            ShowWindow(hwnd, 9); // SW_RESTORE
            SetForegroundWindow(hwnd);
        }
    }
}

/// 向窗口发 WM_CLOSE（切换账号后关闭希沃主窗口，随后由线程重新拉起）。
fn close_window(hwnd: isize) {
    #[link(name = "user32")]
    extern "system" {
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }
    unsafe {
        SendMessageW(hwnd, 0x0010, 0, 0);
    }
}

slint::include_modules!();

/// 悬浮窗状态（模型 + 跟随器 + 用户是否已手动关闭）。
#[derive(Clone)]
struct OverlayUi {
    model: Rc<VecModel<OverlayAccount>>,
    ctrl: Option<Arc<overlay::Overlay>>,
    dismissed: Arc<AtomicBool>,
}

impl OverlayUi {
    /// 把希沃生效区（前 6 个）之外的账号同步到悬浮窗，并按需启用/停用跟随。
    fn refresh(&self, cfg: &config::Config) {
        let rows: Vec<OverlayAccount> = cfg
            .accounts
            .iter()
            .skip(sso::MAX_VISIBLE_ACCOUNTS)
            .map(|a| OverlayAccount {
                name: a.display_name().into(),
                masked: a.masked_contact().into(),
            })
            .collect();
        let has_more = !rows.is_empty();
        self.model.set_vec(rows);
        if let Some(o) = &self.ctrl {
            o.update_status(overlay::OverlayStatus {
                enabled: has_more,
                dismissed: self.dismissed.load(Ordering::Relaxed),
            });
        }
    }
}

fn status_text(a: &config::Account) -> String {
    match a.health_state.as_str() {
        "ok" => "正常".into(),
        "warn" => "重试中".into(),
        "bad" => "需处理".into(),
        _ => {
            if a.has_token() {
                "已登录".into()
            } else {
                "未登录".into()
            }
        }
    }
}

fn status_kind(a: &config::Account) -> &'static str {
    match a.health_state.as_str() {
        "ok" => "ok",
        "warn" => "warn",
        "bad" => "bad",
        _ => "idle",
    }
}

/// 账号头像用的首字符（备注优先，取第一个字符并转大写）。
fn initial_of(name: &str) -> String {
    name.trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".to_string())
}

fn account_rows(cfg: &config::Config) -> Vec<AccountRow> {
    cfg.accounts
        .iter()
        .map(|a| {
            let name = a.display_name();
            AccountRow {
                id: a.id.clone().into(),
                initial: initial_of(&name).into(),
                name: name.into(),
                username: a.masked_contact().into(),
                status: status_text(a).into(),
                source: a.source.clone().into(),
                status_kind: status_kind(a).into(),
            }
        })
        .collect()
}

/// 汇总健康状态文案（账号页顶部）。
fn health_summary(cfg: &config::Config) -> String {
    let total = cfg.accounts.len();
    let ok = cfg.accounts.iter().filter(|a| a.health_state == "ok").count();
    let warn = cfg.accounts.iter().filter(|a| a.health_state == "warn").count();
    let bad = cfg.accounts.iter().filter(|a| a.health_state == "bad").count();
    if total == 0 {
        return String::new();
    }
    let mut msg = format!("账号 {total} 个：正常 {ok}，重试中 {warn}，需处理 {bad}");
    if let Some(last) = cfg
        .accounts
        .iter()
        .rev()
        .find(|a| !a.health_message.is_empty())
    {
        msg.push_str(&format!(" · 最近：{}", last.health_message));
    }
    msg
}

/// 把 RFC3339 时间戳格式化成界面友好的「YYYY-MM-DD HH:MM」。
fn format_sync_time(raw: &str) -> String {
    raw.trim()
        .replace('T', " ")
        .chars()
        .take(16)
        .collect()
}

/// 刷新云端选择弹窗的「已选 N 个」计数。
fn update_pool_selection_ui(pool_model: &VecModel<PoolRow>, ui: &slint::Weak<MainWindow>) {
    let mut count = 0usize;
    for i in 0..pool_model.row_count() {
        if pool_model
            .row_data(i)
            .map(|r| r.selected)
            .unwrap_or(false)
        {
            count += 1;
        }
    }
    if let Some(ui) = ui.upgrade() {
        ui.set_pool_selected_count(count as i32);
        ui.set_pool_selected_text(format!("已选 {count} 个").into());
    }
}

/// 后台线程拉取云端账号池 → 在 UI 线程填入选择弹窗（不自动合并到本地）。
fn start_pool_fetch(
    config: Arc<Mutex<config::Config>>,
    pool_model: Rc<VecModel<PoolRow>>,
    pool_data: Arc<Mutex<Vec<cloud::CloudAccount>>>,
    data_dir: PathBuf,
    ui: slint::Weak<MainWindow>,
) {
    let cloud_cfg = {
        let Ok(mut cfg) = config.lock() else { return };
        if cfg.cloud.url.trim().is_empty() {
            cfg.cloud.url = cloud::DEFAULT_POOL_URL.to_string();
        }
        cfg.cloud.clone()
    };
    if cloud_cfg.endpoint().is_empty() {
        if let Some(ui) = ui.upgrade() {
            ui.set_cloud_status("账号池地址未配置".into());
        }
        return;
    }
    if let Some(ui) = ui.upgrade() {
        ui.set_cloud_status("正在获取账号池…".into());
        ui.set_pool_loading(true);
    }
    let rx = cloud::spawn_sync(cloud_cfg);
    let timer = Rc::new(Timer::default());
    let timer_in_cb = timer.clone();
    timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        match rx.try_recv() {
            Err(TryRecvError::Empty) => {}
            Ok(Ok(sync)) => {
                timer_in_cb.stop();
                let rows: Vec<PoolRow> = sync
                    .pool
                    .accounts
                    .iter()
                    .map(|a| {
                        let name = if !a.remark.trim().is_empty() {
                            a.remark.trim().to_string()
                        } else if !a.name.trim().is_empty() {
                            a.name.trim().to_string()
                        } else {
                            a.username.clone()
                        };
                        PoolRow {
                            name: name.into(),
                            username: config::mask_contact(&a.username).into(),
                            selected: false,
                        }
                    })
                    .collect();
                let count = rows.len();
                if let Ok(mut data) = pool_data.lock() {
                    *data = sync.pool.accounts.clone();
                }
                pool_model.set_vec(rows);
                let mut note = String::new();
                if !sync.from_cache {
                    if let Ok(mut cfg) = config.lock() {
                        cfg.cloud.stamp_last_sync();
                        cfg.save(&data_dir);
                        if let Some(ui) = ui.upgrade() {
                            ui.set_cloud_last_sync(
                                format!(
                                    "上次刷新：{}",
                                    format_sync_time(&cfg.cloud.last_sync.clone().unwrap_or_default())
                                )
                                .into(),
                            );
                        }
                    }
                } else if let Some(err) = &sync.network_error {
                    note = format!("（网络失败，显示本地缓存：{err}）");
                }
                if let Some(ui) = ui.upgrade() {
                    ui.set_pool_loading(false);
                    ui.set_pool_visible(true);
                    ui.set_pool_selected_count(0);
                    ui.set_pool_selected_text("已选 0 个".into());
                    ui.set_cloud_status(format!("账号池共 {count} 个账号{note}").into());
                }
                logger::info(&format!("云端账号池已拉取：{count} 个账号"));
            }
            Ok(Err(e)) => {
                timer_in_cb.stop();
                if let Some(ui) = ui.upgrade() {
                    ui.set_pool_loading(false);
                    ui.set_cloud_status(format!("获取账号池失败：{e}").into());
                }
                logger::warn(&format!("云端账号池拉取失败: {e}"));
            }
            Err(TryRecvError::Disconnected) => {
                timer_in_cb.stop();
                if let Some(ui) = ui.upgrade() {
                    ui.set_pool_loading(false);
                    ui.set_cloud_status("账号池线程异常退出".into());
                }
            }
        }
    });
}

fn main() -> Result<(), slint::PlatformError> {
    let data_dir = config::data_dir();
    logger::init(&data_dir);
    logger::info("SeewoAutoLogin (Rust) 启动");

    let args: Vec<String> = std::env::args().collect();
    let start_minimized = args.iter().any(|a| a == "--minimized");

    // 单实例：已有进程在跑时通知它显示主窗口后退出，避免多开
    let mut instance = match single_instance::acquire() {
        single_instance::Acquire::Primary(p) => Some(p),
        single_instance::Acquire::AlreadyRunning => {
            if start_minimized {
                logger::info("已有实例在运行，本次为 --minimized 启动，直接退出");
            } else {
                logger::info("检测到已有实例在运行，通知其显示主窗口");
                single_instance::activate_existing();
            }
            return Ok(());
        }
    };

    // 管理员权限：SSO 快捷登录需要 hosts 映射与本地网关
    if !elevation::is_admin() {
        if args.iter().any(|a| a == "--elevated") {
            logger::warn("提权重启后仍未获得管理员权限，以降级模式运行");
        } else {
            logger::info("非管理员权限，请求 UAC 提权重启");
            // 先释放单实例锁，避免提权重启的新进程把自己当成第二实例
            drop(instance.take());
            if elevation::try_elevate() {
                return Ok(());
            }
            logger::warn("用户取消 UAC 或提权失败，以降级模式继续运行（SSO 快捷登录可能失效）");
            instance = match single_instance::acquire() {
                single_instance::Acquire::Primary(p) => Some(p),
                single_instance::Acquire::AlreadyRunning => {
                    if !start_minimized {
                        single_instance::activate_existing();
                    }
                    return Ok(());
                }
            };
        }
    }

    let config = Arc::new(Mutex::new(config::Config::load(&data_dir)));
    let model = Rc::new(VecModel::<AccountRow>::from(Vec::<AccountRow>::new()));

    let ui = MainWindow::new()?;
    ui.set_accounts(ModelRc::from(model.clone()));

    // 单实例通知：第二个进程发来「显示主窗口」信号时，把窗口从托盘/最小化恢复并拉到前台
    if let Some(p) = instance.as_ref() {
        let ui_weak = ui.as_weak();
        p.spawn_show_listener(move || {
            let weak = ui_weak.clone();
            // 事件循环可能还没启动，invoke 失败就短暂重试
            for _ in 0..50 {
                let weak_inner = weak.clone();
                if slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_inner.upgrade() {
                        show_main_window(&ui);
                    }
                })
                .is_ok()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }

    let pool_model = Rc::new(VecModel::<PoolRow>::from(Vec::<PoolRow>::new()));
    let pool_data: Arc<Mutex<Vec<cloud::CloudAccount>>> = Arc::new(Mutex::new(Vec::new()));
    ui.set_pool_rows(ModelRc::from(pool_model.clone()));
    ui.set_pool_selected_text("".into());

    // 回填云端状态与健康状态（账号池地址/令牌不再在界面展示）
    {
        let cfg = config.lock().unwrap();
        ui.set_cloud_status("点击「刷新账号池」，从云端池挑选要添加的账号".into());
        ui.set_cloud_last_sync(
            cfg.cloud
                .last_sync
                .as_ref()
                .map(|t| format!("上次刷新：{}", format_sync_time(t)))
                .unwrap_or_default()
                .into(),
        );
        model.set_vec(account_rows(&cfg));
        ui.set_health_status(health_summary(&cfg).into());
    }

    // 悬浮窗：超过希沃生效区（6 个）的账号用悬浮窗展示。
    // 先 show 再 hide 让 Slint/winit 创建原生窗口并拿到 HWND，之后由 overlay 跟踪线程按需显示。
    let overlay_window = OverlayWindow::new()?;
    let overlay_model = Rc::new(VecModel::<OverlayAccount>::from(Vec::<OverlayAccount>::new()));
    overlay_window.set_accounts(ModelRc::from(overlay_model.clone()));
    overlay_window.set_heading("未加入希沃列表".into());
    overlay_window.set_status("".into());
    overlay_window.show()?;
    let overlay_hwnd = window_hwnd(overlay_window.window()).unwrap_or(0);
    overlay_window.hide()?;
    let overlay_ctrl = match overlay::Overlay::start(overlay::OverlayConfig::new(overlay_hwnd)) {
        Ok(o) => Some(Arc::new(o)),
        Err(e) => {
            logger::warn(&format!("悬浮窗跟踪启动失败: {e}"));
            None
        }
    };
    let overlay = OverlayUi {
        model: overlay_model,
        ctrl: overlay_ctrl,
        dismissed: Arc::new(AtomicBool::new(false)),
    };
    {
        let cfg = config.lock().unwrap();
        overlay.refresh(&cfg);
    }

    // 悬浮窗：点击账号 → 提到列表首位 → 保存 → 关闭希沃主窗口 → 2 秒后重新启动
    {
        let overlay = overlay.clone();
        let config = config.clone();
        let data_dir = data_dir.clone();
        let model = model.clone();
        let ui_weak = ui.as_weak();
        let overlay_weak = overlay_window.as_weak();
        overlay_window.on_pick(move |idx| {
            let idx = idx.max(0) as usize;
            let (rows, health) = {
                let Ok(mut cfg) = config.lock() else { return };
                let pos = sso::MAX_VISIBLE_ACCOUNTS + idx;
                if pos >= cfg.accounts.len() {
                    return;
                }
                let acc = cfg.accounts.remove(pos);
                logger::info(&format!("悬浮窗切换账号: {}", acc.display_name()));
                cfg.accounts.insert(0, acc);
                cfg.save(&data_dir);
                overlay.refresh(&cfg);
                (account_rows(&cfg), health_summary(&cfg))
            };
            model.set_vec(rows);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_health_status(health.into());
            }
            if let Some(ov) = overlay_weak.upgrade() {
                let _ = ov.hide();
            }
            std::thread::spawn(move || {
                if let Some(win) = seewo::find_main_window() {
                    close_window(win.hwnd);
                }
                std::thread::sleep(Duration::from_secs(2));
                match seewo::find_executable() {
                    Some(exe) => {
                        if let Err(e) = std::process::Command::new(&exe).spawn() {
                            logger::warn(&format!("重新启动希沃失败: {e}"));
                        }
                    }
                    None => logger::warn("未找到希沃白板可执行文件，无法重新启动"),
                }
            });
        });
    }

    // 悬浮窗：点击 ✕ → 本次会话不再自动弹出
    {
        let overlay = overlay.clone();
        let overlay_weak = overlay_window.as_weak();
        overlay_window.on_dismiss(move || {
            overlay.dismissed.store(true, Ordering::Relaxed);
            if let Some(ov) = overlay_weak.upgrade() {
                let _ = ov.hide();
            }
            if let Some(ctrl) = &overlay.ctrl {
                let snap = ctrl.snapshot();
                ctrl.update_status(overlay::OverlayStatus {
                    enabled: snap.enabled,
                    dismissed: true,
                });
            }
            logger::info("用户关闭悬浮窗");
        });
    }

    // 添加账号（备注 / 希沃账号 / 密码）
    {
        let config = config.clone();
        let model = model.clone();
        let data_dir = data_dir.clone();
        let ui_weak = ui.as_weak();
        let overlay = overlay.clone();
        ui.on_add_account(move |remark, username, password| {
            let remark = remark.trim().to_string();
            let username = username.trim().to_string();
            let password = password.to_string();
            if username.is_empty() {
                return;
            }
            let (rows, health) = {
                let Ok(mut cfg) = config.lock() else { return };
                let display = if remark.is_empty() {
                    username.clone()
                } else {
                    remark.clone()
                };
                let id = format!("acc-{}", chrono::Utc::now().timestamp_millis());
                cfg.accounts.push(config::Account {
                    id,
                    name: display.clone(),
                    remark,
                    username,
                    password,
                    source: cloud::SOURCE_LOCAL.to_string(),
                    ..Default::default()
                });
                cfg.save(&data_dir);
                overlay.refresh(&cfg);
                logger::info(&format!("已添加账号：{display}"));
                (account_rows(&cfg), health_summary(&cfg))
            };
            model.set_vec(rows);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_health_status(health.into());
            }
        });
    }

    // 删除账号：先弹确认窗
    {
        let pending: Rc<std::cell::Cell<i32>> = Rc::new(std::cell::Cell::new(-1));
        {
            let config = config.clone();
            let ui_weak = ui.as_weak();
            let pending = pending.clone();
            ui.on_remove_account(move |idx| {
                let name = {
                    let Ok(cfg) = config.lock() else { return };
                    match cfg.accounts.get(idx as usize) {
                        Some(a) => a.display_name(),
                        None => return,
                    }
                };
                pending.set(idx);
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_delete_dialog_name(name.into());
                    ui.set_delete_dialog_visible(true);
                }
            });
        }
        {
            let ui_weak = ui.as_weak();
            ui.on_cancel_remove(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_delete_dialog_visible(false);
                }
            });
        }
        {
            let config = config.clone();
            let model = model.clone();
            let data_dir = data_dir.clone();
            let ui_weak = ui.as_weak();
            let overlay = overlay.clone();
            let pending = pending.clone();
            ui.on_confirm_remove(move || {
                let idx = pending.get();
                if idx < 0 {
                    return;
                }
                let (rows, health) = {
                    let Ok(mut cfg) = config.lock() else { return };
                    let idx = idx as usize;
                    if idx >= cfg.accounts.len() {
                        return;
                    }
                    cfg.accounts.remove(idx);
                    cfg.save(&data_dir);
                    overlay.refresh(&cfg);
                    (account_rows(&cfg), health_summary(&cfg))
                };
                model.set_vec(rows);
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_health_status(health.into());
                    ui.set_delete_dialog_visible(false);
                }
                logger::info("已删除账号");
            });
        }
    }

    // 编辑账号：打开弹窗回填 → 保存修改
    {
        let config = config.clone();
        let ui_weak = ui.as_weak();
        ui.on_open_edit_account(move |idx| {
            let data = {
                let Ok(cfg) = config.lock() else { return };
                match cfg.accounts.get(idx as usize) {
                    Some(a) => Some((idx, a.remark.clone(), a.username.clone(), a.password.clone())),
                    None => None,
                }
            };
            if let Some((idx, remark, username, password)) = data {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_edit_index(idx);
                    ui.set_edit_remark(remark.into());
                    ui.set_edit_username(username.into());
                    ui.set_edit_password(password.into());
                    ui.set_edit_dialog_visible(true);
                }
            }
        });
    }
    {
        let config = config.clone();
        let model = model.clone();
        let data_dir = data_dir.clone();
        let ui_weak = ui.as_weak();
        let overlay = overlay.clone();
        ui.on_save_edit_account(move |idx, remark, username, password| {
            let idx = idx.max(0) as usize;
            let username = username.trim().to_string();
            if username.is_empty() {
                return;
            }
            let remark = remark.trim().to_string();
            let password = password.to_string();
            let (rows, health) = {
                let Ok(mut cfg) = config.lock() else { return };
                let Some(acc) = cfg.accounts.get_mut(idx) else { return };
                let username_changed = acc.username != username;
                let password_changed = !password.is_empty() && acc.password != password;
                acc.remark = remark;
                acc.username = username;
                if !password.is_empty() {
                    acc.password = password;
                }
                if username_changed || password_changed {
                    acc.token.clear();
                    acc.user_info = None;
                    acc.health_state.clear();
                    acc.health_message.clear();
                }
                cfg.save(&data_dir);
                overlay.refresh(&cfg);
                (account_rows(&cfg), health_summary(&cfg))
            };
            model.set_vec(rows);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_health_status(health.into());
            }
            logger::info("已编辑账号");
        });
    }

    // 登录：后台线程跑 tokio + SeewoAuthService，UI 定时器轮询结果
    {
        let config = config.clone();
        let model = model.clone();
        let data_dir = data_dir.clone();
        let ui_weak = ui.as_weak();
        let overlay = overlay.clone();
        ui.on_login_account(move |idx| {
            let idx = idx as usize;
            let (account_id, username, password) = {
                let Ok(cfg) = config.lock() else { return };
                match cfg.accounts.get(idx) {
                    Some(a) => (a.id.clone(), a.username.clone(), a.password.clone()),
                    None => return,
                }
            };
            if let Some(mut row) = model.row_data(idx) {
                row.status = "登录中…".into();
                row.status_kind = "warn".into();
                model.set_row_data(idx, row);
            }
            let (tx, rx) =
                mpsc::channel::<Result<(String, Option<String>, Option<auth::SeewoUserInfo>), String>>();
            std::thread::spawn(move || {
                let result = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(async move {
                        let mut svc = auth::SeewoAuthService::new();
                        let r = svc.login_async(&username, &password).await;
                        if r.success {
                            let name = r
                                .user_info
                                .as_ref()
                                .map(|u| {
                                    if !u.nick_name.is_empty() {
                                        u.nick_name.clone()
                                    } else if !u.real_name.is_empty() {
                                        u.real_name.clone()
                                    } else {
                                        u.user_name.clone()
                                    }
                                })
                                .unwrap_or_default();
                            Ok((name, r.token, r.user_info))
                        } else {
                            Err(r.error_message.unwrap_or_else(|| "登录失败".to_string()))
                        }
                    }),
                    Err(e) => Err(format!("运行时创建失败: {e}")),
                };
                let _ = tx.send(result);
            });
            let timer = Rc::new(Timer::default());
            let timer_in_cb = timer.clone();
            let timer_config = config.clone();
            let timer_model = model.clone();
            let timer_dir = data_dir.clone();
            let timer_ui = ui_weak.clone();
            let timer_overlay = overlay.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
                match rx.try_recv() {
                    Err(TryRecvError::Empty) => {}
                    Ok(Ok((name, token, user_info))) => {
                        timer_in_cb.stop();
                        let (rows, health) = {
                            let Ok(mut cfg) = timer_config.lock() else { return };
                            if let Some(acc) = cfg.accounts.iter_mut().find(|a| a.id == account_id)
                            {
                                if !name.is_empty() {
                                    acc.name = name.clone();
                                }
                                if let Some(token) = token {
                                    acc.token = token;
                                }
                                if user_info.is_some() {
                                    acc.user_info = user_info;
                                }
                                acc.health_state = "ok".into();
                                acc.health_message = "登录成功".into();
                                acc.last_token_exchange_at_utc = Some(chrono::Utc::now());
                                acc.next_retry_at_utc = None;
                                acc.transient_failure_count = 0;
                            }
                            cfg.save(&timer_dir);
                            timer_overlay.refresh(&cfg);
                            (account_rows(&cfg), health_summary(&cfg))
                        };
                        timer_model.set_vec(rows);
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_health_status(health.into());
                        }
                        logger::info("登录成功");
                    }
                    Ok(Err(e)) => {
                        timer_in_cb.stop();
                        if let Some(mut row) = timer_model.row_data(idx) {
                            let short: String = e.chars().take(40).collect();
                            row.status = format!("失败: {short}").into();
                            row.status_kind = "bad".into();
                            timer_model.set_row_data(idx, row);
                        }
                        logger::warn(&format!("登录失败: {e}"));
                    }
                    Err(TryRecvError::Disconnected) => {
                        timer_in_cb.stop();
                        if let Some(mut row) = timer_model.row_data(idx) {
                            row.status = "登录线程异常".into();
                            row.status_kind = "bad".into();
                            timer_model.set_row_data(idx, row);
                        }
                    }
                }
            });
        });
    }

    // 全部续期：后台线程跑一轮保活（force）
    {
        let config = config.clone();
        let model = model.clone();
        let data_dir = data_dir.clone();
        let ui_weak = ui.as_weak();
        ui.on_refresh_all(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_health_status("正在续期…".into());
            }
            let (tx, rx) = mpsc::channel::<(usize, usize)>();
            let thread_config = config.clone();
            let thread_dir = data_dir.clone();
            std::thread::spawn(move || {
                let result = keepalive::run_keepalive(&thread_config, &thread_dir, true, None);
                let _ = tx.send(result);
            });
            let timer = Rc::new(Timer::default());
            let timer_in_cb = timer.clone();
            let timer_config = config.clone();
            let timer_model = model.clone();
            let timer_ui = ui_weak.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(200), move || {
                match rx.try_recv() {
                    Err(TryRecvError::Empty) => {}
                    Ok((refreshed, failed)) => {
                        timer_in_cb.stop();
                        let (rows, health) = {
                            let Ok(cfg) = timer_config.lock() else { return };
                            (account_rows(&cfg), health_summary(&cfg))
                        };
                        timer_model.set_vec(rows);
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_health_status(
                                format!("续期完成：成功 {refreshed} 个，失败 {failed} 个 · {health}")
                                    .into(),
                            );
                        }
                    }
                    Err(TryRecvError::Disconnected) => {
                        timer_in_cb.stop();
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_health_status("续期线程异常".into());
                        }
                    }
                }
            });
        });
    }

    // 关于：打开 GitHub 仓库与个人主页
    ui.on_open_github(|| {
        const REPO_URL: &str = "https://github.com/i5114514kf/SeewoAutoLogin-rs";
        if !elevation::open_url(REPO_URL) {
            logger::warn("打开 GitHub 链接失败");
        }
    });
    ui.on_open_homepage(|| {
        const HOME_URL: &str = "https://www.510904.xyz";
        if !elevation::open_url(HOME_URL) {
            logger::warn("打开个人主页链接失败");
        }
    });

    // 云端：刷新账号池 → 弹出选择窗口
    {
        let config = config.clone();
        let pool_model = pool_model.clone();
        let pool_data = pool_data.clone();
        let data_dir = data_dir.clone();
        let ui_weak = ui.as_weak();
        ui.on_fetch_pool(move || {
            start_pool_fetch(
                config.clone(),
                pool_model.clone(),
                pool_data.clone(),
                data_dir.clone(),
                ui_weak.clone(),
            );
        });
    }

    // 云端：关闭选择窗口
    {
        let ui_weak = ui.as_weak();
        ui.on_close_pool(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_pool_visible(false);
            }
        });
    }

    // 云端：勾选 / 取消某个账号
    {
        let pool_model = pool_model.clone();
        let ui_weak = ui.as_weak();
        ui.on_toggle_pool(move |idx| {
            let idx = idx.max(0) as usize;
            if let Some(mut row) = pool_model.row_data(idx) {
                row.selected = !row.selected;
                pool_model.set_row_data(idx, row);
                update_pool_selection_ui(&pool_model, &ui_weak);
            }
        });
    }

    // 云端：全选 / 清空
    {
        let pool_model = pool_model.clone();
        let ui_weak = ui.as_weak();
        ui.on_set_all_pool_selected(move |enable| {
            let count = pool_model.row_count();
            for i in 0..count {
                if let Some(mut row) = pool_model.row_data(i) {
                    if row.selected != enable {
                        row.selected = enable;
                        pool_model.set_row_data(i, row);
                    }
                }
            }
            update_pool_selection_ui(&pool_model, &ui_weak);
        });
    }

    // 云端：把勾选的账号添加到本地
    {
        let config = config.clone();
        let data_dir = data_dir.clone();
        let model = model.clone();
        let ui_weak = ui.as_weak();
        let overlay = overlay.clone();
        let pool_model = pool_model.clone();
        let pool_data = pool_data.clone();
        ui.on_add_selected_pool(move || {
            let selected: Vec<cloud::CloudAccount> = {
                let Ok(data) = pool_data.lock() else { return };
                let count = pool_model.row_count();
                let mut out = Vec::new();
                for i in 0..count {
                    if let Some(row) = pool_model.row_data(i) {
                        if row.selected {
                            if let Some(acc) = data.get(i) {
                                out.push(acc.clone());
                            }
                        }
                    }
                }
                out
            };
            if selected.is_empty() {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_cloud_status("请先勾选要添加的账号".into());
                }
                return;
            }
            let selected_count = selected.len();
            let (rows, health, msg) = {
                let Ok(mut cfg) = config.lock() else { return };
                let pool = cloud::CloudPool {
                    version: cloud::POOL_VERSION,
                    updated_at: None,
                    accounts: selected,
                };
                let report = cloud::merge_accounts(&mut cfg.accounts, &pool);
                cfg.save(&data_dir);
                overlay.refresh(&cfg);
                let msg = format!(
                    "已添加 {} 个账号，跳过已存在 {} 个",
                    report.added, report.skipped_existing
                );
                (account_rows(&cfg), health_summary(&cfg), msg)
            };
            model.set_vec(rows);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_health_status(health.into());
                ui.set_cloud_status(msg.into());
                ui.set_pool_visible(false);
            }
            logger::info(&format!("从云端账号池选择添加 {selected_count} 个账号"));
        });
    }

    // 云端：上传本地账号到云端池
    {
        let config = config.clone();
        let ui_weak = ui.as_weak();
        ui.on_upload_cloud(move || {
            let (cloud_cfg, accounts) = {
                let Ok(cfg) = config.lock() else { return };
                (cfg.cloud.clone(), cfg.accounts.clone())
            };
            if cloud_cfg.endpoint().is_empty() {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_cloud_status("账号池地址未配置".into());
                }
                return;
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_cloud_status("正在上传…".into());
            }
            let rx = cloud::spawn_push(cloud_cfg, accounts);
            let timer = Rc::new(Timer::default());
            let timer_in_cb = timer.clone();
            let timer_ui = ui_weak.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
                match rx.try_recv() {
                    Err(TryRecvError::Empty) => {}
                    Ok(Ok(count)) => {
                        timer_in_cb.stop();
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_cloud_status(
                                format!("上传完成，云端池现共 {count} 个账号").into(),
                            );
                        }
                        logger::info(&format!("云端账号池上传完成：合并后共 {count} 个账号"));
                    }
                    Ok(Err(e)) => {
                        timer_in_cb.stop();
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_cloud_status(format!("上传失败：{e}").into());
                        }
                        logger::warn(&format!("云端账号池上传失败: {e}"));
                    }
                    Err(TryRecvError::Disconnected) => {
                        timer_in_cb.stop();
                        if let Some(ui) = timer_ui.upgrade() {
                            ui.set_cloud_status("上传线程异常退出".into());
                        }
                    }
                }
            });
        });
    }

    // 后台保活（20 秒后首轮，之后每 5 分钟）
    keepalive::start_background(config.clone(), data_dir.clone());

    // 开机自启（管理员优先计划任务，否则 HKCU Run）
    let autostart_on = autostart::is_enabled_for_current_exe();
    ui.set_autostart(autostart_on);
    ui.set_autostart_status(
        if autostart_on {
            autostart::describe_state()
        } else if autostart::is_enabled() {
            "已启用（指向其他位置，勾选可修正）"
        } else {
            "未启用"
        }
        .into(),
    );
    {
        let ui_weak = ui.as_weak();
        ui.on_toggle_autostart(move |enabled| {
            let result = if enabled {
                autostart::enable()
            } else {
                autostart::disable()
            };
            if let Err(e) = &result {
                logger::error(&format!("开机自启设置失败: {e:?}"));
            }
            if let Some(ui) = ui_weak.upgrade() {
                let actual = autostart::is_enabled_for_current_exe();
                ui.set_autostart(actual);
                ui.set_autostart_status(
                    if result.is_ok() {
                        if actual {
                            autostart::describe_state()
                        } else {
                            "已关闭"
                        }
                    } else {
                        "设置失败，详见日志"
                    }
                    .into(),
                );
            }
        });
    }

    // 托盘
    let _tray = match tray::Tray::spawn(tray::TrayConfig {
        tooltip: "SeewoAutoLogin".into(),
        icon_path: None,
        show_overlay_item: true,
    }) {
        Ok((tray, rx)) => {
            let ui_weak = ui.as_weak();
            let tray_ctrl = overlay.ctrl.clone();
            let tray_dismissed = overlay.dismissed.clone();
            let tray_overlay_window = overlay_window.as_weak();
            std::thread::spawn(move || {
                for ev in rx {
                    let ui_weak = ui_weak.clone();
                    let tray_ctrl = tray_ctrl.clone();
                    let tray_dismissed = tray_dismissed.clone();
                    let tray_overlay_window = tray_overlay_window.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            match ev {
                                tray::TrayEvent::ShowWindow => {
                                    show_main_window(&ui);
                                }
                                tray::TrayEvent::ShowOverlay => {
                                    if let Some(ctrl) = &tray_ctrl {
                                        let snap = ctrl.snapshot();
                                        if snap.visible {
                                            tray_dismissed.store(true, Ordering::Relaxed);
                                            ctrl.update_status(overlay::OverlayStatus {
                                                enabled: snap.enabled,
                                                dismissed: true,
                                            });
                                            if let Some(ov) = tray_overlay_window.upgrade() {
                                                let _ = ov.hide();
                                            }
                                        } else if snap.enabled {
                                            tray_dismissed.store(false, Ordering::Relaxed);
                                            ctrl.update_status(overlay::OverlayStatus {
                                                enabled: true,
                                                dismissed: false,
                                            });
                                            ctrl.refresh();
                                        }
                                    }
                                }
                                tray::TrayEvent::Exit => {
                                    // 直接退出整个程序，不留后台
                                    if let Some(ov) = tray_overlay_window.upgrade() {
                                        let _ = ov.hide();
                                    }
                                    let _ = slint::quit_event_loop();
                                }
                            }
                        }
                    });
                }
            });
            Some(tray)
        }
        Err(e) => {
            logger::error(&format!("托盘初始化失败: {e:?}"));
            None
        }
    };

    // SSO 本地网关：希沃白板通过 http://local.id.seewo.com:24300 拉取账号列表并完成快捷登录
    let _sso_server = {
        let (login_tx, login_rx) = mpsc::channel::<()>();
        let login_tx = Arc::new(Mutex::new(login_tx));

        let get_config: sso_server::GetConfigFn = {
            let config = config.clone();
            Arc::new(move || config.clone())
        };
        let get_visible_accounts: sso_server::GetVisibleAccountsFn = {
            let config = config.clone();
            Arc::new(move || {
                let Ok(cfg) = config.lock() else { return Vec::new() };
                cfg.accounts.clone()
            })
        };
        let save_config: sso_server::SaveConfigFn = {
            let config = config.clone();
            let data_dir = data_dir.clone();
            Arc::new(move || {
                let Ok(cfg) = config.lock() else { return };
                cfg.save(&data_dir);
            })
        };
        let on_login_success: sso_server::OnLoginSuccessFn = {
            let login_tx = login_tx.clone();
            Arc::new(move |acc: &mut config::Account| {
                logger::info(&format!("SSO 登录成功: {}", acc.display_name()));
                if let Ok(tx) = login_tx.lock() {
                    let _ = tx.send(());
                }
            })
        };
        let on_qr_token_validated: sso_server::OnQrTokenValidatedFn =
            Arc::new(|_acc: &mut config::Account, _token: &str| {});
        let confirm_stop_easi_agent: sso_server::ConfirmStopFn = Box::new(|pid, path| {
            logger::info(&format!(
                "SSO 端口被希沃 EasiAgent 占用（pid={pid}，{path}），结束它以启用快捷登录"
            ));
            true
        });

        // 登录成功事件（SSO 线程）→ UI 线程刷新列表
        {
            let config = config.clone();
            let model = model.clone();
            let ui_weak = ui.as_weak();
            let overlay = overlay.clone();
            let timer = Rc::new(Timer::default());
            let timer_in_cb = timer.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(300), move || {
                match login_rx.try_recv() {
                    Err(TryRecvError::Empty) => {}
                    Ok(()) => {
                        let (rows, health) = {
                            let Ok(cfg) = config.lock() else { return };
                            overlay.refresh(&cfg);
                            (account_rows(&cfg), health_summary(&cfg))
                        };
                        model.set_vec(rows);
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_health_status(health.into());
                        }
                    }
                    Err(TryRecvError::Disconnected) => {
                        timer_in_cb.stop();
                    }
                }
            });
        }

        match sso_server::SsoServer::start(sso_server::SsoServerCallbacks {
            get_config,
            get_visible_accounts,
            on_login_success,
            on_qr_token_validated,
            save_config,
            confirm_stop_easi_agent,
        }) {
            Ok(server) => {
                logger::info(&format!("SSO 网关已监听 127.0.0.1:{}", server.port()));
                Some(server)
            }
            Err(e) => {
                logger::error(&format!("SSO 网关启动失败: {e}"));
                None
            }
        }
    };

    // 手动关闭主窗口（点 X）：只隐藏到托盘，程序继续后台运行；退出只能走托盘菜单「退出」。
    // 托盘初始化失败时没有退出入口，点 X 直接退出，避免留下无法恢复的隐形进程。
    let has_tray = _tray.is_some();
    ui.window().on_close_requested(move || {
        if has_tray {
            logger::info("用户点击 X 关闭主窗口，已隐藏到托盘继续后台运行");
        } else {
            logger::warn("托盘不可用，关闭主窗口即退出程序");
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });

    // 必须用 run_event_loop_until_quit：默认 run_event_loop/ui.run() 会在最后一个窗口隐藏时退出事件循环，
    // 导致点 X 隐藏到托盘后进程直接退出。托盘是自绘 Win32 图标，Slint 感知不到，不能依赖它保活。
    if start_minimized {
        logger::info("以 --minimized 启动，仅驻留托盘");
        slint::run_event_loop_until_quit()
    } else {
        logger::info("主窗口已创建");
        ui.show()?;
        let result = slint::run_event_loop_until_quit();
        let _ = ui.hide();
        result
    }
}
