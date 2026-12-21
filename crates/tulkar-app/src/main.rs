#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;
use tulkar_core::firewall::{self, FirewallState};
use tulkar_core::history::{History, HistoryView, Point};

const TRAY_ID: &str = "main";
const TASK_NAME: &str = "Tulkar";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct AppState {
    history: Arc<Mutex<History>>,
}

fn lock(history: &Mutex<History>) -> std::sync::MutexGuard<'_, History> {
    history.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_history(state: State<AppState>, minutes: u32) -> HistoryView {
    lock(&state.history).view(minutes.clamp(1, 60))
}

#[tauri::command]
fn get_history_point(state: State<AppState>, timestamp_ms: u64) -> Option<Point> {
    lock(&state.history).point_at(timestamp_ms)
}

#[tauri::command]
async fn get_firewall() -> Result<FirewallState, String> {
    blocking(firewall::state).await
}

#[tauri::command]
async fn block_address(address: String) -> Result<Vec<String>, String> {
    blocking(move || firewall::block_address(&address)).await
}

#[tauri::command]
async fn block_application(path: String, direction: Option<String>) -> Result<Vec<String>, String> {
    blocking(move || firewall::block_application(&path, direction.as_deref().unwrap_or("both"))).await
}

#[tauri::command]
async fn remove_rule(name: String) -> Result<(), String> {
    blocking(move || firewall::remove_rule(&name)).await
}

#[tauri::command]
async fn set_rule_enabled(id: String, enabled: bool) -> Result<(), String> {
    blocking(move || firewall::set_rule_enabled(&id, enabled)).await
}

#[tauri::command]
async fn delete_rule(id: String) -> Result<(), String> {
    blocking(move || firewall::delete_rule(&id)).await
}

/// Shows the file selected in File Explorer.
#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    let target = Path::new(&path);
    if !target.is_absolute() || path.contains('"') {
        return Err("Invalid file path.".into());
    }
    if !target.exists() {
        return Err(format!("File no longer exists: {path}"));
    }
    Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{path}\""))
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn schtasks(args: &[&str]) -> Result<bool, String> {
    Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|output| output.status.success())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_autostart() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).unwrap_or(false)
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Creates or removes the scheduled task that starts the app at logon with the highest privileges.
#[tauri::command]
fn set_autostart(enabled: bool) -> Result<bool, String> {
    const DENIED: &str = "The scheduled task could not be changed. This setting requires Tulkar to run as administrator.";
    if !enabled {
        if get_autostart() && !schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])? {
            return Err(DENIED.into());
        }
        return Ok(false);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts the Tulkar system monitor at logon.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>--hidden</Arguments></Exec></Actions>
</Task>"#,
        user = xml_escape(&user),
        exe = xml_escape(&exe.to_string_lossy()),
    );
    let file = std::env::temp_dir().join(format!("tulkar-task-{}.xml", std::process::id()));
    let mut encoded = vec![0xFF, 0xFE];
    encoded.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&file, encoded).map_err(|e| e.to_string())?;
    let created = schtasks(&[
        "/Create",
        "/TN",
        TASK_NAME,
        "/XML",
        &file.to_string_lossy(),
        "/F",
    ]);
    let _ = std::fs::remove_file(&file);
    if created? {
        Ok(true)
    } else {
        Err(DENIED.into())
    }
}

/// Returns the path of the file launched by the second instance if it is newer than this instance's start.
fn newer_build(args: &[String], cwd: &str, started: SystemTime) -> Option<PathBuf> {
    let invoked = Path::new(args.first()?);
    let path = if invoked.is_absolute() {
        invoked.to_path_buf()
    } else {
        Path::new(cwd).join(invoked)
    };
    let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
    (modified > started).then_some(path)
}

/// Launches the given file shortly after this instance exits (with the same privileges).
fn relaunch(path: &Path) {
    let _ = Command::new("cmd.exe")
        .raw_arg(format!(
            "/C \"ping -n 3 127.0.0.1 >nul & start \"\" \"{}\"\"",
            path.display()
        ))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let _ = app.notification().builder().title(title).body(body).show();
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show Tulkar", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Tulkar")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

fn main() {
    let data_dir = std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("Tulkar"));
    let history = Arc::new(Mutex::new(History::new(data_dir)));
    let exit_history = history.clone();
    let hide_notice_shown = AtomicBool::new(false);
    let start_hidden = std::env::args().any(|a| a == "--hidden");
    let started = SystemTime::now();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(move |app, args, cwd| {
            // If the file on disk was replaced after this instance started, the running instance is
            // stale: it hands over to the new version, so no manual restart is needed after an update.
            match newer_build(&args, &cwd, started) {
                Some(path) => {
                    relaunch(&path);
                    app.exit(0);
                }
                None => show_main(app),
            }
        }))
        .plugin(tauri_plugin_notification::init())
        .manage(AppState {
            history: history.clone(),
        })
        .invoke_handler(tauri::generate_handler![
            get_history,
            get_history_point,
            get_firewall,
            block_address,
            block_application,
            remove_rule,
            set_rule_enabled,
            delete_rule,
            reveal_path,
            get_autostart,
            set_autostart
        ])
        .on_window_event(move |window, event| {
            // Closing the window does not quit the app; recording continues in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                if !hide_notice_shown.swap(true, Ordering::Relaxed) {
                    notify(
                        window.app_handle(),
                        "Tulkar is running in the background",
                        "Recording continues. Use the system tray icon to open or quit.",
                    );
                }
            }
        })
        .setup(move |app| {
            build_tray(app.handle())?;
            if !start_hidden {
                show_main(app.handle());
            }
            let handle = app.handle().clone();
            let history = history.clone();
            std::thread::spawn(move || {
                let mut collector = tulkar_core::Collector::new();
                let mut reported: HashSet<String> = HashSet::new();
                loop {
                    std::thread::sleep(Duration::from_millis(1000));
                    let snapshot = collector.sample();
                    let alert = lock(&history).record(&snapshot);
                    if let Some(incident) = alert {
                        notify(&handle, "Tulkar: bottleneck detected", &incident.text);
                    }
                    for finding in snapshot.findings.iter().filter(|f| f.severity == "high") {
                        if reported.insert(finding.key.clone()) {
                            notify(&handle, "Tulkar: suspicious activity", &finding.title);
                        }
                    }
                    if let Some(tray) = handle.tray_by_id(TRAY_ID) {
                        let memory = snapshot.memory.used as f64
                            / snapshot.memory.total.max(1) as f64
                            * 100.0;
                        let _ = tray.set_tooltip(Some(format!(
                            "Tulkar · CPU {:.0}% · Memory {:.0}%\n{}",
                            snapshot.cpu.usage_percent, memory, snapshot.diagnosis.text
                        )));
                    }
                    // No data is sent to the UI while the window is hidden; recording continues regardless.
                    let visible = handle
                        .get_webview_window("main")
                        .is_some_and(|w| w.is_visible().unwrap_or(false));
                    if visible {
                        let _ = handle.emit("snapshot", &snapshot);
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to start Tulkar")
        .run(move |_app, event| {
            if let RunEvent::Exit = event {
                lock(&exit_history).flush();
            }
        });
}
