//! Reads the time firewall rules were added from the Windows event log.
//!
//! Rules do not store a creation date themselves; the only source is the "rule added" events.
//! The log is limited to 1 MB by default, so it only covers recent days.

use std::collections::HashMap;

use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows::core::HSTRING;

const CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
/// 2004 and 2097: a rule was added to the local policy (older and newer Windows versions).
const ADDED: &str = "*[System[(EventID=2004 or EventID=2097)]]";
const MAX_EVENTS: usize = 5000;

#[derive(Default)]
pub struct RuleLog {
    /// Rule key -> most recent time it was added (Unix ms).
    pub added: HashMap<String, u64>,
    /// Time of the oldest record in the log; additions older than this are unknown.
    pub since_ms: Option<u64>,
}

/// Key that matches a log event to a rule in the firewall.
pub fn key(name: &str, direction: i32, protocol: i32, app: &str, local: &str, remote: &str) -> String {
    let port = |p: &str| if p == "*" { String::new() } else { p.to_string() };
    format!(
        "{name}\u{1f}{direction}\u{1f}{protocol}\u{1f}{}\u{1f}{}\u{1f}{}",
        app.to_lowercase(),
        port(local),
        port(remote)
    )
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn data(xml: &str, name: &str) -> String {
    let open = format!("<Data Name='{name}'>");
    let Some(start) = xml.find(&open).map(|i| i + open.len()) else {
        return String::new();
    };
    let end = xml[start..].find("</Data>").map_or(xml.len(), |i| start + i);
    unescape(&xml[start..end])
}

/// "2026-12-21T19:02:39.1234567Z" -> Unix ms
fn timestamp(xml: &str) -> Option<u64> {
    let marker = "SystemTime='";
    let start = xml.find(marker)? + marker.len();
    let text = xml.get(start..start + 23)?;
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let millis = number(20..23).unwrap_or(0);
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millis).ok()
}

unsafe fn render(event: EVT_HANDLE, buffer: &mut Vec<u16>) -> Option<String> {
    unsafe {
        for _ in 0..2 {
            let mut used = 0u32;
            let mut properties = 0u32;
            let ok = EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                (buffer.len() * 2) as u32,
                Some(buffer.as_mut_ptr() as *mut _),
                &mut used,
                &mut properties,
            );
            if ok.is_ok() {
                let len = (used as usize / 2).min(buffer.len());
                let text = &buffer[..len];
                let end = text.iter().position(|&c| c == 0).unwrap_or(len);
                return Some(String::from_utf16_lossy(&text[..end]));
            }
            if used as usize > buffer.len() * 2 {
                buffer.resize(used as usize / 2 + 16, 0);
            } else {
                return None;
            }
        }
        None
    }
}

unsafe fn query(xpath: &str, reverse: bool, limit: usize, mut visit: impl FnMut(&str)) {
    unsafe {
        let flags = EvtQueryChannelPath.0 | if reverse { EvtQueryReverseDirection.0 } else { 0 };
        let Ok(results) = EvtQuery(None, &HSTRING::from(CHANNEL), &HSTRING::from(xpath), flags)
        else {
            return;
        };
        let mut buffer = vec![0u16; 8192];
        let mut seen = 0usize;
        'outer: loop {
            let mut handles = [0isize; 64];
            let mut returned = 0u32;
            if EvtNext(results, &mut handles, 1000, 0, &mut returned).is_err() || returned == 0 {
                break;
            }
            for &handle in &handles[..returned as usize] {
                let event = EVT_HANDLE(handle);
                if seen < limit
                    && let Some(xml) = render(event, &mut buffer)
                {
                    visit(&xml);
                }
                seen += 1;
                let _ = EvtClose(event);
            }
            if seen >= limit {
                break 'outer;
            }
        }
        let _ = EvtClose(results);
    }
}

pub fn read() -> RuleLog {
    let mut log = RuleLog::default();
    unsafe {
        // Walked newest to oldest; the first record seen for a rule is its most recent addition.
        query(ADDED, true, MAX_EVENTS, |xml| {
            let Some(time) = timestamp(xml) else {
                return;
            };
            let number = |name: &str| data(xml, name).parse::<i32>().unwrap_or(0);
            let rule = key(
                &data(xml, "RuleName"),
                number("Direction"),
                number("Protocol"),
                &data(xml, "ApplicationPath"),
                &data(xml, "LocalPorts"),
                &data(xml, "RemotePorts"),
            );
            log.added.entry(rule).or_insert(time);
        });
        query("*", false, 1, |xml| log.since_ms = timestamp(xml));
    }
    log
}
