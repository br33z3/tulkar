use std::collections::HashMap;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::Win32::System::Threading::{
    GR_GDIOBJECTS, GR_USEROBJECTS, GetCurrentProcess, GetGuiResources, GetPriorityClass,
    GetProcessHandleCount, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsHungAppWindow, IsWindowVisible,
};
use windows::core::{BOOL, HSTRING};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub struct ToolhelpEntry {
    pub threads: u32,
}

pub fn toolhelp_processes() -> HashMap<u32, ToolhelpEntry> {
    let mut out = HashMap::new();
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    let snapshot = OwnedHandle(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_err() {
        return out;
    }
    loop {
        out.insert(
            entry.th32ProcessID,
            ToolhelpEntry {
                threads: entry.cntThreads,
            },
        );
        if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
            break;
        }
    }
    out
}

#[derive(Default)]
pub struct HandleInfo {
    pub handles: Option<u32>,
    pub gdi_objects: Option<u32>,
    pub user_objects: Option<u32>,
    pub priority: Option<String>,
}

pub fn handle_info(pid: u32) -> HandleInfo {
    let mut info = HandleInfo::default();
    let (handle, full) = match unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) } {
        Ok(h) => (h, true),
        Err(_) => match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(h) => (h, false),
            Err(_) => return info,
        },
    };
    let handle = OwnedHandle(handle);
    let mut count = 0u32;
    if unsafe { GetProcessHandleCount(handle.0, &mut count) }.is_ok() {
        info.handles = Some(count);
    }
    if full {
        info.gdi_objects = Some(unsafe { GetGuiResources(handle.0, GR_GDIOBJECTS) });
        info.user_objects = Some(unsafe { GetGuiResources(handle.0, GR_USEROBJECTS) });
    }
    info.priority = match unsafe { GetPriorityClass(handle.0) } {
        0x40 => Some("idle"),
        0x4000 => Some("below_normal"),
        0x20 => Some("normal"),
        0x8000 => Some("above_normal"),
        0x80 => Some("high"),
        0x100 => Some("realtime"),
        _ => None,
    }
    .map(str::to_owned);
    info
}

#[derive(Default)]
pub struct WindowState {
    pub title: Option<String>,
    pub not_responding: bool,
}

unsafe extern "system" fn enum_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let map = unsafe { &mut *(lparam.0 as *mut HashMap<u32, WindowState>) };
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        return true.into();
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == 0 {
        return true.into();
    }
    let state = map.entry(pid).or_default();
    if unsafe { IsHungAppWindow(hwnd) }.as_bool() {
        state.not_responding = true;
    }
    if state.title.is_none() {
        let mut buffer = [0u16; 256];
        let len = unsafe { GetWindowTextW(hwnd, &mut buffer) };
        if len > 0 {
            state.title = Some(String::from_utf16_lossy(&buffer[..len as usize]));
        }
    }
    true.into()
}

pub fn window_states() -> HashMap<u32, WindowState> {
    let mut map: HashMap<u32, WindowState> = HashMap::new();
    unsafe {
        let _ = EnumWindows(Some(enum_window), LPARAM(&mut map as *mut _ as isize));
    }
    map
}

pub fn performance_info() -> Option<PERFORMANCE_INFORMATION> {
    let mut info = PERFORMANCE_INFORMATION::default();
    let size = size_of::<PERFORMANCE_INFORMATION>() as u32;
    info.cb = size;
    unsafe { GetPerformanceInfo(&mut info, size) }.ok()?;
    Some(info)
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = OwnedHandle(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// Maps NT device paths (\\Device\\HarddiskVolume3) to drive letters (C:).
pub fn device_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let mut buffer = [0u16; 512];
        let len = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut buffer)) };
        if len == 0 {
            continue;
        }
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(0);
        if end > 0 {
            out.push((String::from_utf16_lossy(&buffer[..end]), drive));
        }
    }
    out
}
