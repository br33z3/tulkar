use std::net::IpAddr;
use std::path::Path;

use serde::Serialize;
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIRECTION,
    NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH, VariantClear};
use windows::Win32::UI::Shell::SHLoadIndirectString;
use windows::core::{BSTR, HSTRING, Interface};

/// Name prefix and group of the rules added by Tulkar; only these can be removed.
pub const OWNED_PREFIX: &str = "Tulkar: ";
const GROUP: &str = "Tulkar";

#[derive(Debug, Clone, Serialize)]
pub struct FirewallRule {
    /// Time the rule was added, read from the event log (Unix ms); none if older than the log.
    pub created_ms: Option<u64>,
    #[serde(skip)]
    log_key: String,
    /// Identifier that distinguishes the rule in operations.
    pub id: String,
    /// Actual rule name; used when removing it.
    pub name: String,
    /// Resolved name for display.
    pub title: String,
    pub description: String,
    pub application: String,
    pub direction: &'static str,
    pub action: &'static str,
    pub enabled: bool,
    pub protocol: String,
    pub local_ports: String,
    pub remote_ports: String,
    pub remote_addresses: String,
    pub group: String,
    /// Added by Tulkar; can be removed from the UI.
    pub owned: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileState {
    pub name: &'static str,
    pub active: bool,
    pub enabled: bool,
    pub default_inbound: &'static str,
    pub default_outbound: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallState {
    /// Earliest moment covered by the event log; rules added before it have no known date.
    pub log_since_ms: Option<u64>,
    pub profiles: Vec<ProfileState>,
    pub rules: Vec<FirewallRule>,
}

struct ComGuard(bool);

impl ComGuard {
    fn new() -> Self {
        // If COM is already initialized in another mode (an error is returned), the existing apartment is used.
        Self(unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok())
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

fn text(result: windows::core::Result<BSTR>) -> String {
    result
        .map(|b| String::from_utf16_lossy(&b))
        .unwrap_or_default()
}

/// Converts indirect names of the form "@{package?ms-resource://...}" into readable text.
fn display(raw: String) -> String {
    if !raw.starts_with('@') {
        return raw;
    }
    let mut buffer = [0u16; 512];
    if unsafe { SHLoadIndirectString(&HSTRING::from(raw.as_str()), &mut buffer, None) }.is_ok() {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(0);
        if end > 0 {
            return String::from_utf16_lossy(&buffer[..end]);
        }
    }
    // If it cannot be resolved, the first part of the package name is descriptive enough.
    raw.trim_start_matches("@{")
        .split(['_', '?'])
        .next()
        .unwrap_or(&raw)
        .to_string()
}

fn error(e: windows::core::Error) -> String {
    if e.code().0 as u32 == 0x8007_0005 {
        "Access denied: changing the firewall requires administrator rights.".into()
    } else {
        e.message().to_string()
    }
}

fn action_name(action: windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION) -> &'static str {
    if action == NET_FW_ACTION_ALLOW {
        "allow"
    } else {
        "block"
    }
}

fn protocol_name(protocol: i32) -> String {
    match protocol {
        1 => "ICMPv4".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        256 => "any".into(),
        other => other.to_string(),
    }
}

unsafe fn read_rule(rule: &INetFwRule) -> FirewallRule {
    unsafe {
        let name = text(rule.Name());
        FirewallRule {
            created_ms: None,
            log_key: crate::fwlog::key(
                &name,
                rule.Direction().map(|d| d.0).unwrap_or(0),
                rule.Protocol().unwrap_or(256),
                &text(rule.ApplicationName()),
                &text(rule.LocalPorts()),
                &text(rule.RemotePorts()),
            ),
            id: fingerprint(rule),
            owned: name.starts_with(OWNED_PREFIX),
            title: display(name.clone()),
            name,
            description: display(text(rule.Description())),
            application: text(rule.ApplicationName()),
            direction: if rule.Direction().ok() == Some(NET_FW_RULE_DIR_OUT) {
                "out"
            } else {
                "in"
            },
            action: rule.Action().map(action_name).unwrap_or("allow"),
            enabled: rule.Enabled().map(|b| b.as_bool()).unwrap_or(false),
            protocol: protocol_name(rule.Protocol().unwrap_or(256)),
            local_ports: text(rule.LocalPorts()),
            remote_ports: text(rule.RemotePorts()),
            remote_addresses: text(rule.RemoteAddresses()),
            group: display(text(rule.Grouping())),
        }
    }
}

unsafe fn policy() -> Result<INetFwPolicy2, String> {
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL) }.map_err(error)
}

pub fn state() -> Result<FirewallState, String> {
    let _com = ComGuard::new();
    unsafe {
        let policy = policy()?;
        let current = policy.CurrentProfileTypes().unwrap_or(0);
        let profile = |name, kind: NET_FW_PROFILE_TYPE2| ProfileState {
            name,
            active: current & kind.0 != 0,
            enabled: policy
                .get_FirewallEnabled(kind)
                .map(|b| b.as_bool())
                .unwrap_or(false),
            default_inbound: policy
                .get_DefaultInboundAction(kind)
                .map(action_name)
                .unwrap_or("block"),
            default_outbound: policy
                .get_DefaultOutboundAction(kind)
                .map(action_name)
                .unwrap_or("allow"),
        };
        let profiles = vec![
            profile("domain", NET_FW_PROFILE2_DOMAIN),
            profile("private", NET_FW_PROFILE2_PRIVATE),
            profile("public", NET_FW_PROFILE2_PUBLIC),
        ];

        let rules_object: INetFwRules = policy.Rules().map_err(error)?;
        let mut rules = Vec::new();
        each_rule(&rules_object, |rule| {
            rules.push(read_rule(rule));
            true
        })?;
        let log = crate::fwlog::read();
        for rule in &mut rules {
            rule.created_ms = log.added.get(&rule.log_key).copied();
        }
        rules.sort_by(|a, b| b.owned.cmp(&a.owned).then_with(|| a.title.cmp(&b.title)));
        Ok(FirewallState {
            log_since_ms: log.since_ms,
            profiles,
            rules,
        })
    }
}

unsafe fn add_rule(
    rules: &INetFwRules,
    name: &str,
    description: &str,
    direction: NET_FW_RULE_DIRECTION,
    configure: impl Fn(&INetFwRule) -> windows::core::Result<()>,
) -> Result<(), String> {
    unsafe {
        // An existing rule with the same name is removed first; otherwise the call is a harmless no-op.
        let _ = rules.Remove(&BSTR::from(name));
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_ALL).map_err(error)?;
        (|| -> windows::core::Result<()> {
            rule.SetName(&BSTR::from(name))?;
            rule.SetDescription(&BSTR::from(description))?;
            rule.SetGrouping(&BSTR::from(GROUP))?;
            rule.SetDirection(direction)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            configure(&rule)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            rules.Add(&rule)
        })()
        .map_err(error)
    }
}

/// Adds two rules that block outbound traffic to and inbound traffic from the given remote address.
pub fn block_address(address: &str) -> Result<Vec<String>, String> {
    let ip: IpAddr = address
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address: {address}"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err("Loopback, unspecified or multicast addresses cannot be blocked.".into());
    }
    let _com = ComGuard::new();
    unsafe {
        let rules = policy()?.Rules().map_err(error)?;
        let target = BSTR::from(ip.to_string());
        let mut names = Vec::new();
        for (direction, label) in [(NET_FW_RULE_DIR_OUT, "outbound"), (NET_FW_RULE_DIR_IN, "inbound")] {
            let name = format!("{OWNED_PREFIX}{ip} {label}");
            add_rule(
                &rules,
                &name,
                "Address block added by Tulkar",
                direction,
                |rule| rule.SetRemoteAddresses(&target),
            )?;
            names.push(name);
        }
        Ok(names)
    }
}

/// Blocks the given application's traffic. `direction`: "out" (outbound), "in" (inbound) or
/// "both". The rule is bound to the file path and affects every process running from that exe.
pub fn block_application(path: &str, direction: &str) -> Result<Vec<String>, String> {
    let file = Path::new(path);
    if !file.is_absolute() || !file.is_file() {
        return Err(format!("Application file not found: {path}"));
    }
    let _com = ComGuard::new();
    unsafe {
        let rules = policy()?.Rules().map_err(error)?;
        let target = BSTR::from(path);
        let mut names = Vec::new();
        let wanted: &[(NET_FW_RULE_DIRECTION, &str)] = match direction {
            "out" => &[(NET_FW_RULE_DIR_OUT, "outbound")],
            "in" => &[(NET_FW_RULE_DIR_IN, "inbound")],
            "both" => &[(NET_FW_RULE_DIR_OUT, "outbound"), (NET_FW_RULE_DIR_IN, "inbound")],
            other => return Err(format!("Invalid direction: {other}")),
        };
        for &(direction, label) in wanted {
            let name = format!("{OWNED_PREFIX}{path} {label}");
            add_rule(
                &rules,
                &name,
                "Application block added by Tulkar",
                direction,
                |rule| rule.SetApplicationName(&target),
            )?;
            names.push(name);
        }
        Ok(names)
    }
}

/// Removes only rules added by Tulkar.
pub fn remove_rule(name: &str) -> Result<(), String> {
    if !name.starts_with(OWNED_PREFIX) {
        return Err("Only rules added by Tulkar can be removed here.".into());
    }
    let _com = ComGuard::new();
    unsafe {
        let rules = policy()?.Rules().map_err(error)?;
        rules.Remove(&BSTR::from(name)).map_err(error)
    }
}

/// Walks the rules in order; stops when `visit` returns false.
unsafe fn each_rule(
    rules: &INetFwRules,
    mut visit: impl FnMut(&INetFwRule) -> bool,
) -> Result<(), String> {
    unsafe {
        let enumerator: IEnumVARIANT = rules._NewEnum().and_then(|u| u.cast()).map_err(error)?;
        loop {
            let mut items = [VARIANT::default()];
            let mut fetched = 0u32;
            let _ = enumerator.Next(&mut items, &mut fetched);
            if fetched == 0 {
                return Ok(());
            }
            let inner = &items[0].Anonymous.Anonymous;
            let rule = if inner.vt == VT_DISPATCH {
                (*inner.Anonymous.pdispVal)
                    .as_ref()
                    .and_then(|dispatch: &IDispatch| dispatch.cast::<INetFwRule>().ok())
            } else {
                None
            };
            let _ = VariantClear(&mut items[0]);
            if let Some(rule) = rule
                && !visit(&rule)
            {
                return Ok(());
            }
        }
    }
}

/// Rule names are not unique (a TCP and a UDP rule can share a name), so all identifying
/// fields are joined to tell rules apart.
unsafe fn fingerprint(rule: &INetFwRule) -> String {
    unsafe {
        [
            text(rule.Name()),
            rule.Direction().map(|d| d.0).unwrap_or(0).to_string(),
            rule.Action().map(|a| a.0).unwrap_or(0).to_string(),
            rule.Protocol().unwrap_or(256).to_string(),
            text(rule.ApplicationName()),
            text(rule.ServiceName()),
            text(rule.LocalPorts()),
            text(rule.RemotePorts()),
            text(rule.LocalAddresses()),
            text(rule.RemoteAddresses()),
            rule.Profiles().unwrap_or(0).to_string(),
        ]
        .join("\u{1f}")
    }
}

unsafe fn find_rule(rules: &INetFwRules, id: &str) -> Result<INetFwRule, String> {
    unsafe {
        let mut found = None;
        each_rule(rules, |rule| {
            if fingerprint(rule) == id {
                found = Some(rule.clone());
                false
            } else {
                true
            }
        })?;
        found.ok_or_else(|| "Rule not found; the list may have changed, refresh and try again.".into())
    }
}

/// Enables or disables any rule (reversible).
pub fn set_rule_enabled(id: &str, enabled: bool) -> Result<(), String> {
    let _com = ComGuard::new();
    unsafe {
        let rules = policy()?.Rules().map_err(error)?;
        let rule = find_rule(&rules, id)?;
        rule.SetEnabled(VARIANT_BOOL(if enabled { -1 } else { 0 }))
            .map_err(error)
    }
}

/// Permanently deletes any rule.
pub fn delete_rule(id: &str) -> Result<(), String> {
    let _com = ComGuard::new();
    unsafe {
        let rules = policy()?.Rules().map_err(error)?;
        let rule = find_rule(&rules, id)?;
        // Removal works by name and takes the first rule with that name; to target the right
        // rule it is first renamed to something unique.
        let original = rule.Name().map_err(error)?;
        let unique = format!(
            "Tulkar-delete-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        rule.SetName(&BSTR::from(unique.as_str())).map_err(error)?;
        if let Err(e) = rules.Remove(&BSTR::from(unique.as_str())) {
            let _ = rule.SetName(&original);
            return Err(error(e));
        }
        Ok(())
    }
}
