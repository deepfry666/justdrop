//! Strict `awdl0` + IPv6 Link-Local (`fe80::/64`) Windows Firewall rule specification,
//! validation, portable [`FirewallManager`] trait, [`MockFirewallManager`] for CI, and
//! `#[cfg(windows)]` `WindowsFirewallManager`.
//!
//! Security redline (`docs/ARCHITECTURE.md` §5):
//! Inbound AirDrop HTTPS (TCP 8771) and mDNS (UDP 5353) rules MUST be scoped exclusively
//! to virtual interface `awdl0` and remote IPv6 link-local subnet `fe80::/64`, with zero
//! exposure on standard Wi-Fi or Ethernet interfaces.

use crate::error::{Result, ServiceError};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use std::sync::Mutex;

/// Only virtual interface permitted for JustDrop inbound firewall rules.
pub const REQUIRED_FIREWALL_INTERFACE: &str = "awdl0";

/// Only remote address scope permitted for JustDrop inbound firewall rules.
pub const REQUIRED_REMOTE_SUBNET: &str = "fe80::/64";

/// AirDrop HTTPS inbound TCP port.
pub const AIRDROP_HTTPS_PORT: u16 = 8771;

/// AirDrop mDNS inbound UDP port.
pub const MDNS_PORT: u16 = 5353;

/// Default Windows Firewall rule group for all JustDrop rules.
pub const FIREWALL_RULE_GROUP: &str = "JustDrop AWDL";

/// Default rule name for AirDrop HTTPS inbound traffic on `awdl0`.
pub const RULE_NAME_AIRDROP_HTTPS: &str = "JustDrop AirDrop HTTPS (awdl0)";

/// Default rule name for AirDrop mDNS inbound traffic on `awdl0`.
pub const RULE_NAME_AIRDROP_MDNS: &str = "JustDrop AirDrop mDNS (awdl0)";

/// Transport protocol for a [`FirewallRuleSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FirewallProtocol {
    /// TCP (used for AirDrop HTTPS on port 8771).
    Tcp,
    /// UDP (used for AirDrop mDNS on port 5353).
    Udp,
}

impl FirewallProtocol {
    /// Returns the uppercase protocol token (`"TCP"` or `"UDP"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Traffic direction for a [`FirewallRuleSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDirection {
    /// Inbound traffic into the host.
    Inbound,
    /// Outbound traffic leaving the host.
    Outbound,
}

/// Strictly validated inbound firewall rule specification for JustDrop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    /// Unique Windows Firewall display rule name.
    pub name: String,
    /// Network interface alias — MUST equal `"awdl0"`.
    pub interface_alias: String,
    /// Remote source subnet — MUST equal `"fe80::/64"`.
    pub remote_address: String,
    /// Optional explicit link-local IPv6 address bound on `awdl0` (must be in `fe80::/64`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<Ipv6Addr>,
    /// Transport protocol (`TCP` or `UDP`).
    pub protocol: FirewallProtocol,
    /// Local port (`8771` for TCP or `5353` for UDP).
    pub local_port: u16,
    /// Traffic direction (MUST be [`FirewallDirection::Inbound`]).
    pub direction: FirewallDirection,
}

impl FirewallRuleSpec {
    /// Returns the canonical pair of JustDrop inbound rules:
    /// 1. TCP 8771 (AirDrop HTTPS) scoped to `awdl0` + `fe80::/64`
    /// 2. UDP 5353 (mDNS) scoped to `awdl0` + `fe80::/64`
    pub fn justdrop_default_rules() -> Vec<Self> {
        vec![
            Self {
                name: RULE_NAME_AIRDROP_HTTPS.to_string(),
                interface_alias: REQUIRED_FIREWALL_INTERFACE.to_string(),
                remote_address: REQUIRED_REMOTE_SUBNET.to_string(),
                local_address: None,
                protocol: FirewallProtocol::Tcp,
                local_port: AIRDROP_HTTPS_PORT,
                direction: FirewallDirection::Inbound,
            },
            Self {
                name: RULE_NAME_AIRDROP_MDNS.to_string(),
                interface_alias: REQUIRED_FIREWALL_INTERFACE.to_string(),
                remote_address: REQUIRED_REMOTE_SUBNET.to_string(),
                local_address: None,
                protocol: FirewallProtocol::Udp,
                local_port: MDNS_PORT,
                direction: FirewallDirection::Inbound,
            },
        ]
    }

    /// Validates that this rule obeys JustDrop's zero-LAN-exposure firewall redline:
    /// - `interface_alias` is strictly `"awdl0"` (never Wi-Fi, Ethernet, or wildcard)
    /// - `remote_address` is strictly IPv6 link-local `"fe80::/64"`
    /// - optional `local_address`, if specified, falls within `fe80::/64`
    /// - `(protocol, local_port)` is exclusively `(Tcp, 8771)` or `(Udp, 5353)`
    /// - `direction` is [`FirewallDirection::Inbound`]
    /// - `name` is non-empty and free of control/injection characters
    pub fn validate(&self) -> Result<()> {
        validate_rule_name(&self.name)?;

        if self.direction != FirewallDirection::Inbound {
            return Err(fw_violation(
                "JustDrop firewall rule spec only authorizes Inbound rules",
            ));
        }

        if self.interface_alias != REQUIRED_FIREWALL_INTERFACE {
            return Err(fw_violation(format!(
                "firewall rule '{}' attempted to target interface '{}' (only '{}' is allowed)",
                self.name, self.interface_alias, REQUIRED_FIREWALL_INTERFACE
            )));
        }

        validate_fe80_slash_64(&self.remote_address)?;

        if let Some(local_ip) = self.local_address
            && !is_in_fe80_slash_64(local_ip)
        {
            return Err(fw_violation(format!(
                "local_address '{local_ip}' is outside required link-local prefix fe80::/64"
            )));
        }

        let allowed_port = matches!(
            (self.protocol, self.local_port),
            (FirewallProtocol::Tcp, AIRDROP_HTTPS_PORT) | (FirewallProtocol::Udp, MDNS_PORT)
        );
        if !allowed_port {
            return Err(fw_violation(format!(
                "firewall rule '{}' requested disallowed {:?} port {} (only TCP 8771 and UDP 5353 are permitted)",
                self.name, self.protocol, self.local_port
            )));
        }

        Ok(())
    }

    /// Builds a strictly validated `powershell.exe` argument vector invoking
    /// `New-NetFirewallRule` bound to `-InterfaceAlias 'awdl0'`, `-LocalAddress`,
    /// `-RemoteAddress 'fe80::/64'`, optional `-Program` scoping, and `-ErrorAction Stop`
    /// (Issue #2).
    pub fn build_windows_add_rule_args(&self) -> Result<Vec<String>> {
        self.build_windows_add_rule_args_for_program(None, true)
    }

    /// Builds a strictly validated `powershell.exe` argument vector with explicit control
    /// over optional `-Program` path scoping and `-InterfaceAlias` binding (Issue #2).
    ///
    /// When `bind_interface_alias` is `true`, `awdl0` MUST already exist (created by Wintun
    /// prior to rule installation). When `false`, scopes strictly to `-LocalAddress 'fe80::/64'`,
    /// `-RemoteAddress 'fe80::/64'`, and `-Program` so rule installation never fails with
    /// "No MSFT_NetAdapter objects found".
    pub fn build_windows_add_rule_args_for_program(
        &self,
        program_path: Option<&std::path::Path>,
        bind_interface_alias: bool,
    ) -> Result<Vec<String>> {
        self.validate()?;
        let local_addr_clause = match self.local_address {
            Some(ip) => format!(" -LocalAddress '{ip}'"),
            None => " -LocalAddress 'fe80::/64'".to_string(),
        };
        let iface_clause = if bind_interface_alias {
            format!(" -InterfaceAlias '{}'", self.interface_alias)
        } else {
            String::new()
        };
        let program_clause = if let Some(prog) = program_path {
            let s = prog.to_string_lossy();
            if s.chars()
                .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '\'' | '`' | '$'))
            {
                return Err(fw_violation(
                    "program path contains forbidden PowerShell metacharacters",
                ));
            }
            format!(" -Program '{s}'")
        } else {
            String::new()
        };
        let command = format!(
            "$ErrorActionPreference = 'Stop'; \
             Remove-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue; \
             New-NetFirewallRule -DisplayName '{name}' -Group '{group}' \
             -Direction Inbound -Action Allow{iface_clause}{program_clause} \
             -Protocol {proto} -LocalPort {port} -RemoteAddress '{remote}'{local_addr_clause} \
             -Profile Any -Enabled True -ErrorAction Stop | Out-Null",
            name = self.name.trim(),
            group = FIREWALL_RULE_GROUP,
            proto = self.protocol.as_str(),
            port = self.local_port,
            remote = self.remote_address,
        );
        Ok(vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            command,
        ])
    }

    /// Builds a strictly validated `powershell.exe` argument vector removing a
    /// JustDrop-managed firewall rule by exact display name.
    ///
    /// Ignores `ObjectNotFound` when the rule is already absent, while propagating real
    /// failures (such as `Access Denied` under a non-elevated token) with a non-zero exit code.
    pub fn build_windows_remove_rule_args(rule_name: &str) -> Result<Vec<String>> {
        validate_rule_name(rule_name)?;
        let command = format!(
            "$ErrorActionPreference = 'Stop'; \
             $rules = @(); \
             try {{ $rules = @(Get-NetFirewallRule -DisplayName '{name}' -ErrorAction Stop) }} \
             catch [Microsoft.Management.Infrastructure.CimException] {{ if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {{ throw }} }}; \
             if ($rules.Count -gt 0) {{ $rules | Remove-NetFirewallRule -ErrorAction Stop; Write-Output 'REMOVED' }} \
             else {{ Write-Output 'NOT_FOUND' }}",
            name = rule_name.trim()
        );
        Ok(vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            command,
        ])
    }
}

fn validate_rule_name(raw: &str) -> Result<()> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(fw_violation(
            "firewall rule name must be 1..=128 characters",
        ));
    }
    if name.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '"' | '\'' | '`' | '$' | '<' | '>' | '\\' | '{' | '}'
            )
    }) {
        return Err(fw_violation(format!(
            "firewall rule name '{name}' contains forbidden characters"
        )));
    }
    Ok(())
}

/// Validates that `subnet` represents exact IPv6 link-local CIDR `fe80::/64`.
pub fn validate_fe80_slash_64(subnet: &str) -> Result<()> {
    let trimmed = subnet.trim();
    let Some((addr_str, prefix_str)) = trimmed.split_once('/') else {
        return Err(fw_violation(format!(
            "remote address '{trimmed}' must be exact CIDR 'fe80::/64'"
        )));
    };
    let prefix: u8 = prefix_str.parse().map_err(|_| {
        fw_violation(format!(
            "remote address '{trimmed}' has invalid prefix length '{prefix_str}'"
        ))
    })?;
    if prefix != 64 {
        return Err(fw_violation(format!(
            "remote address '{trimmed}' must use /64 prefix (got /{prefix})"
        )));
    }
    let ip: Ipv6Addr = addr_str.parse().map_err(|_| {
        fw_violation(format!(
            "remote address '{trimmed}' is not a valid IPv6 address"
        ))
    })?;
    if ip != Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0) {
        return Err(fw_violation(format!(
            "remote address '{trimmed}' is not link-local network 'fe80::/64'"
        )));
    }
    Ok(())
}

/// Returns `true` iff `addr` lies strictly inside `fe80::/64`.
pub const fn is_in_fe80_slash_64(addr: Ipv6Addr) -> bool {
    let segs = addr.segments();
    segs[0] == 0xfe80 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0
}

fn fw_violation(reason: impl Into<String>) -> ServiceError {
    ServiceError::FirewallScopeViolation {
        reason: reason.into(),
    }
}

/// Platform-agnostic interface for managing JustDrop's `awdl0`-scoped firewall rules.
pub trait FirewallManager: Send + Sync {
    /// Validates and installs/updates every rule in `rules`, returning applied rule names.
    fn ensure_rules(&self, rules: &[FirewallRuleSpec]) -> Result<Vec<String>>;

    /// Removes all JustDrop-managed firewall rules, returning removed rule names.
    fn remove_justdrop_rules(&self) -> Result<Vec<String>>;

    /// Lists currently active JustDrop-managed rules.
    fn list_active_rules(&self) -> Result<Vec<FirewallRuleSpec>>;
}

/// Thread-safe in-memory [`FirewallManager`] for cross-platform CI and unit testing.
///
/// Enforces the exact same [`FirewallRuleSpec::validate`] security policy as Windows.
#[derive(Debug, Default)]
pub struct MockFirewallManager {
    active_rules: Mutex<Vec<FirewallRuleSpec>>,
    removed_history: Mutex<Vec<String>>,
}

impl MockFirewallManager {
    /// Creates an empty [`MockFirewallManager`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of every rule name removed over this manager's lifetime.
    pub fn removed_history(&self) -> Vec<String> {
        self.removed_history
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl FirewallManager for MockFirewallManager {
    fn ensure_rules(&self, rules: &[FirewallRuleSpec]) -> Result<Vec<String>> {
        // Validate ALL rules atomically before mutating state.
        for rule in rules {
            rule.validate()?;
        }

        let mut guard = self
            .active_rules
            .lock()
            .map_err(|_| ServiceError::Watchdog {
                reason: "mock firewall mutex poisoned".into(),
            })?;
        let mut applied = Vec::with_capacity(rules.len());
        for rule in rules {
            guard.retain(|existing| existing.name != rule.name);
            guard.push(rule.clone());
            applied.push(rule.name.clone());
        }
        Ok(applied)
    }

    fn remove_justdrop_rules(&self) -> Result<Vec<String>> {
        let mut guard = self
            .active_rules
            .lock()
            .map_err(|_| ServiceError::Watchdog {
                reason: "mock firewall mutex poisoned".into(),
            })?;
        let removed: Vec<String> = guard.drain(..).map(|r| r.name).collect();
        if let Ok(mut hist) = self.removed_history.lock() {
            hist.extend(removed.iter().cloned());
        }
        Ok(removed)
    }

    fn list_active_rules(&self) -> Result<Vec<FirewallRuleSpec>> {
        let guard = self
            .active_rules
            .lock()
            .map_err(|_| ServiceError::Watchdog {
                reason: "mock firewall mutex poisoned".into(),
            })?;
        Ok(guard.clone())
    }
}

/// Real Windows Firewall manager applying `New-NetFirewallRule` / `Remove-NetFirewallRule`
/// strictly bound to `-InterfaceAlias 'awdl0'` and `-RemoteAddress 'fe80::/64'`
/// (`CREATE_NO_WINDOW`, validated-only arguments).
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsFirewallManager {
    tracked_rules: Mutex<Vec<FirewallRuleSpec>>,
}

#[cfg(windows)]
impl WindowsFirewallManager {
    /// Creates a new [`WindowsFirewallManager`].
    pub fn new() -> Self {
        Self::default()
    }

    fn run_powershell(args: &[String]) -> Result<std::process::Output> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        use windows::Win32::System::Threading::CREATE_NO_WINDOW;

        Command::new("powershell.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW.0)
            .output()
            .map_err(|e| ServiceError::io("execute Windows NetFirewallRule command", e))
    }

    fn adapter_alias_exists(alias: &str) -> bool {
        let cmd = format!(
            "if (Get-NetAdapter -Name '{alias}' -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }}"
        );
        let args = vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            cmd,
        ];
        Self::run_powershell(&args)
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

#[cfg(windows)]
impl FirewallManager for WindowsFirewallManager {
    fn ensure_rules(&self, rules: &[FirewallRuleSpec]) -> Result<Vec<String>> {
        let program_path = std::env::current_exe().ok();
        let awdl_exists = Self::adapter_alias_exists(REQUIRED_FIREWALL_INTERFACE);
        let mut arg_sets = Vec::with_capacity(rules.len());
        for rule in rules {
            arg_sets.push((
                rule,
                rule.build_windows_add_rule_args_for_program(program_path.as_deref(), awdl_exists)?,
            ));
        }

        let mut applied = Vec::with_capacity(rules.len());
        for (rule, add_args) in arg_sets {
            let out = Self::run_powershell(&add_args)?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(ServiceError::Watchdog {
                    reason: format!(
                        "New-NetFirewallRule '{}' failed (code {:?}): {} {}",
                        rule.name,
                        out.status.code(),
                        stdout.trim(),
                        stderr.trim()
                    ),
                });
            }
            applied.push(rule.name.clone());
        }

        if let Ok(mut guard) = self.tracked_rules.lock() {
            for rule in rules {
                guard.retain(|r| r.name != rule.name);
                guard.push(rule.clone());
            }
        }
        Ok(applied)
    }

    fn remove_justdrop_rules(&self) -> Result<Vec<String>> {
        let mut names = vec![
            RULE_NAME_AIRDROP_HTTPS.to_string(),
            RULE_NAME_AIRDROP_MDNS.to_string(),
        ];
        if let Ok(mut guard) = self.tracked_rules.lock() {
            for rule in guard.drain(..) {
                if !names.contains(&rule.name) {
                    names.push(rule.name);
                }
            }
        }

        let mut removed = Vec::new();
        for name in names {
            let args = FirewallRuleSpec::build_windows_remove_rule_args(&name)?;
            let out = Self::run_powershell(&args)?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !out.status.success() {
                return Err(ServiceError::Watchdog {
                    reason: format!(
                        "Remove-NetFirewallRule '{}' failed (code {:?}): {} {}",
                        name,
                        out.status.code(),
                        stdout.trim(),
                        stderr.trim()
                    ),
                });
            }
            if stdout.lines().any(|line| line.trim() == "REMOVED") {
                removed.push(name);
            }
        }
        Ok(removed)
    }

    fn list_active_rules(&self) -> Result<Vec<FirewallRuleSpec>> {
        let guard = self
            .tracked_rules
            .lock()
            .map_err(|_| ServiceError::Watchdog {
                reason: "windows firewall mutex poisoned".into(),
            })?;
        Ok(guard.clone())
    }
}

/// Returns the platform-appropriate default [`FirewallManager`] (`WindowsFirewallManager` on
/// Windows, [`MockFirewallManager`] on non-Windows hosts).
pub fn default_firewall() -> std::sync::Arc<dyn FirewallManager> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(WindowsFirewallManager::new())
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(MockFirewallManager::new())
    }
}
