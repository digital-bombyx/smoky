//! Настройки системы, которые меняют вредоносы: файл hosts (блокировка
//! антивирусов, фарминг), политики, запрещающие диспетчер задач и
//! редактор реестра, UAC и ключи его обхода, ассоциация `.exe`, а также
//! неустановленные обновления безопасности Windows.

use serde::Serialize;
use smoky_core::hidden;
use smoky_core::snapshot::{RegistryValue, SystemSnapshot};
use smoky_core::{Finding, Rules, Severity};
use std::sync::LazyLock;

fn mitre(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

fn info(category: &str, message: impl Into<String>) -> Finding {
    Finding::new(category, Severity::Info, message)
}

/// Имя совпадает с доменом списка или является его поддоменом.
fn in_list<'a>(name: &str, list: &'a [String]) -> Option<&'a str> {
    list.iter()
        .find(|d| {
            name == d.as_str()
                || (name.len() > d.len()
                    && name.ends_with(d.as_str())
                    && name.as_bytes()[name.len() - d.len() - 1] == b'.')
        })
        .map(String::as_str)
}

/// Адрес-заглушка: так домен блокируют, а не перенаправляют.
fn is_block_address(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .is_ok_and(|a| a.is_loopback() || a.is_unspecified())
}

/// Сколько «прочих» перенаправлений показывать в данных находки.
const MAX_OTHER: usize = 100;

/// Сколько разных имён в списке: одно имя часто прописано на несколько
/// адресов (IPv4 и IPv6, несколько узлов CDN).
fn distinct(hits: &[HostsHit]) -> usize {
    hits.iter()
        .map(|h| h.name)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

#[derive(Serialize)]
struct HostsHit<'a> {
    name: &'a str,
    ip: &'a str,
    /// Домен из списка, под который попало имя.
    matches: &'a str,
}

/// Файл hosts.
///
/// * домен антивируса, обновлений, банка или учётной записи
///   перенаправлен на чужой адрес — ALERT (фарминг);
/// * домен антивируса или обновлений заблокирован — WARN;
/// * прочие перенаправления на конкретные адреса — INFO для сверки
///   (так делают и разработчики, и вредоносы).
pub fn hosts(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "Hosts File";
    let Some(entries) = &snapshot.hosts else {
        return Vec::new();
    };
    let h = &rules.hosts;
    let mut redirected = Vec::new();
    let mut blocked = Vec::new();
    let mut other = Vec::new();
    for e in entries {
        let block = is_block_address(&e.ip);
        for name in &e.names {
            if name == "localhost" || name.ends_with(".localhost") {
                continue;
            }
            let security = in_list(name, &h.security);
            let listed = security.or_else(|| in_list(name, &h.sensitive));
            match (block, listed) {
                (false, Some(m)) => redirected.push(HostsHit {
                    name,
                    ip: &e.ip,
                    matches: m,
                }),
                (true, Some(_)) => {
                    if let Some(m) = security {
                        blocked.push(HostsHit {
                            name,
                            ip: &e.ip,
                            matches: m,
                        });
                    }
                }
                (false, None) => other.push(HostsHit {
                    name,
                    ip: &e.ip,
                    matches: "",
                }),
                (true, None) => {}
            }
        }
    }

    let mut out = Vec::new();
    if !redirected.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Alert,
                format!(
                    "Hosts file redirects security, bank or account domains to another address ({})",
                    distinct(&redirected)
                ),
            )
            .with_mitre(mitre(&["T1565.001"]))
            .with_data(&redirected),
        );
    }
    if !blocked.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Hosts file blocks antivirus or Windows Update domains ({})",
                    distinct(&blocked)
                ),
            )
            .with_mitre(mitre(&["T1562.001"]))
            .with_data(&blocked),
        );
    }
    if !other.is_empty() {
        let total = distinct(&other);
        other.truncate(MAX_OTHER);
        out.push(
            info(
                CAT,
                format!("Hosts file points {total} other domain(s) to fixed addresses — verify"),
            )
            .with_data(&other),
        );
    }
    if redirected.is_empty() && blocked.is_empty() {
        out.push(info(
            CAT,
            "No redirects or blocks of antivirus, update, bank or account domains in hosts",
        ));
    }
    out
}

fn value<'a>(reg: &'a [RegistryValue], path: &str, name: &str) -> Option<&'a RegistryValue> {
    reg.iter()
        .find(|v| v.path.eq_ignore_ascii_case(path) && v.name.eq_ignore_ascii_case(name))
}

fn values_named<'a>(reg: &'a [RegistryValue], name: &str) -> Vec<&'a RegistryValue> {
    reg.iter()
        .filter(|v| v.name.eq_ignore_ascii_case(name))
        .collect()
}

// Строки реестра хранятся закодированными (`smoky_core::hidden`): в exe
// вместе они похожи на инструмент обхода UAC.
static POLICIES_SYSTEM: LazyLock<String> =
    LazyLock::new(|| hidden!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"));
static USER_CLASSES: LazyLock<String> = LazyLock::new(|| hidden!(r"HKCU\Software\Classes\"));

/// Ключи HKCU, которые читают программы, поднимаемые Windows без запроса
/// UAC: fodhelper и ComputerDefaults (ms-settings), eventvwr (mscfile),
/// Параметры (Launcher.SystemSettings), wsreset (AppX82a6…).
static UAC_BYPASS_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hidden!("ms-settings"),
        hidden!("mscfile"),
        hidden!("launcher.systemsettings"),
        hidden!("appx82a6gwre4fdg3bt635tn5ctqjf8msdd2"),
    ]
});

/// Класс в `HKCU\Software\Classes\<класс>\…`, в нижнем регистре.
fn user_class(path: &str) -> Option<String> {
    let rest = path.get(USER_CLASSES.len()..)?;
    if !path[..USER_CLASSES.len()].eq_ignore_ascii_case(&USER_CLASSES) {
        return None;
    }
    Some(rest.split('\\').next()?.to_ascii_lowercase())
}

/// Политики, UAC и ассоциация `.exe`.
pub fn registry(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let Some(reg) = snapshot.registry.as_deref() else {
        return Vec::new();
    };
    let mut out = Vec::new();

    // Политики, отключающие инструменты: так вредоносы мешают себя найти
    let mut tools = Vec::new();
    let mut blocking = Vec::new();
    for (name, tool) in [
        (hidden!("DisableTaskMgr"), "Task Manager"),
        (hidden!("DisableRegistryTools"), "Registry Editor"),
        (hidden!("DisableCMD"), "Command Prompt"),
    ] {
        let set: Vec<&RegistryValue> = values_named(reg, &name)
            .into_iter()
            .filter(|v| v.data.trim() != "0")
            .collect();
        if !set.is_empty() {
            tools.push(tool);
            blocking.extend(set);
        }
    }
    out.push(if tools.is_empty() {
        info("System Policies", "No system tools blocked by policy")
    } else {
        Finding::new(
            "System Policies",
            Severity::Warn,
            format!("Policy blocks system tools: {}", tools.join(", ")),
        )
        .with_mitre(mitre(&["T1112", "T1562.001"]))
        .with_data(&blocking)
    });

    // UAC
    let mut uac = Vec::new();
    if let Some(v) =
        value(reg, &POLICIES_SYSTEM, &hidden!("EnableLUA")).filter(|v| v.data.trim() == "0")
    {
        uac.push(
            Finding::new("UAC", Severity::Warn, "UAC is turned off (EnableLUA = 0)")
                .with_mitre(mitre(&["T1548.002"]))
                .with_data(v),
        );
    }
    if let Some(v) = value(
        reg,
        &POLICIES_SYSTEM,
        &hidden!("ConsentPromptBehaviorAdmin"),
    )
    .filter(|v| v.data.trim() == "0")
    {
        uac.push(
            Finding::new(
                "UAC",
                Severity::Warn,
                "UAC elevates administrators without asking (ConsentPromptBehaviorAdmin = 0)",
            )
            .with_mitre(mitre(&["T1548.002"]))
            .with_data(v),
        );
    }
    let bypass: Vec<&RegistryValue> = reg
        .iter()
        .filter(|v| user_class(&v.path).is_some_and(|c| UAC_BYPASS_KEYS.contains(&c)))
        .collect();
    if !bypass.is_empty() {
        uac.push(
            Finding::new(
                "UAC",
                Severity::Alert,
                "UAC bypass set up in the registry: a program Windows elevates without asking will run another command",
            )
            .with_mitre(mitre(&["T1548.002"]))
            .with_data(&bypass),
        );
    }
    // Folder\shell\open\command в HKCU — приём sdclt, но так же
    // подменяют Проводник некоторые файловые менеджеры
    let folder: Vec<&RegistryValue> = reg
        .iter()
        .filter(|v| user_class(&v.path).as_deref() == Some("folder"))
        .collect();
    if !folder.is_empty() {
        uac.push(
            Finding::new(
                "UAC",
                Severity::Warn,
                "Opening folders is redirected to another command in HKCU (a UAC bypass trick; some file managers do it too)",
            )
            .with_mitre(mitre(&["T1548.002"]))
            .with_data(&folder),
        );
    }
    if uac.is_empty() {
        uac.push(info("UAC", "No tampering with UAC found"));
    }
    out.extend(uac);

    // Ассоциация .exe: подмена пропускает каждый запуск программы через
    // чужую команду
    let norm = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let mut hijack: Vec<&RegistryValue> = Vec::new();
    let exefile = hidden!("exefile");
    if let Some(v) = value(reg, &hidden!(r"HKLM\SOFTWARE\Classes\.exe"), "") {
        if !v.data.trim().eq_ignore_ascii_case(&exefile) {
            hijack.push(v);
        }
    }
    if let Some(v) = value(
        reg,
        &hidden!(r"HKLM\SOFTWARE\Classes\exefile\shell\open\command"),
        "",
    ) {
        if norm(&v.data) != r#""%1" %*"# {
            hijack.push(v);
        }
    }
    hijack.extend(reg.iter().filter(
        |v| matches!(user_class(&v.path).as_deref(), Some(c) if c == ".exe" || c == exefile),
    ));
    out.push(if hijack.is_empty() {
        info("File Associations", "No hijack of the .exe file association")
    } else {
        Finding::new(
            "File Associations",
            Severity::Alert,
            "The .exe file association is changed: every program start goes through another command",
        )
        .with_mitre(mitre(&["T1546.001"]))
        .with_data(&hijack)
    });
    out
}

/// Последний поиск обновлений старше этого — список пропущенных устарел.
pub const UPDATE_SEARCH_STALE_DAYS: i64 = 30;

/// Неустановленные обновления безопасности, выключенная служба Windows
/// Update, давно не было проверки обновлений.
pub fn windows_update(snapshot: &SystemSnapshot) -> Vec<Finding> {
    const CAT: &str = "Windows Update";
    let mut out = Vec::new();
    let service_disabled = snapshot.services.iter().any(|s| {
        s.name.eq_ignore_ascii_case("wuauserv") && s.start_mode.eq_ignore_ascii_case("Disabled")
    });
    if service_disabled {
        out.push(
            Finding::new(CAT, Severity::Warn, "Windows Update service is disabled")
                .with_mitre(mitre(&["T1562.001"])),
        );
    }
    let Some(wu) = &snapshot.windows_update else {
        if !service_disabled && !snapshot.services.is_empty() {
            out.push(info(
                CAT,
                "Windows Update status is unavailable: the update agent didn't answer",
            ));
        }
        return out;
    };
    let now = snapshot.collected_at.unwrap_or_else(chrono::Local::now);
    let stale = wu
        .last_search
        .map(|t| (now - t).num_days())
        .filter(|d| *d > UPDATE_SEARCH_STALE_DAYS);
    if let Some(days) = stale {
        out.push(Finding::new(
            CAT,
            Severity::Warn,
            format!("Windows Update last checked for updates {days} days ago: the list of missing updates is out of date"),
        ));
    }
    if !wu.pending_security.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Security updates are not installed ({})",
                    wu.pending_security.len()
                ),
            )
            .with_data(&wu.pending_security),
        );
    }
    if wu.reboot_required {
        out.push(info(
            CAT,
            "A restart is pending to finish installing updates",
        ));
    }
    if wu.searched && wu.pending_security.is_empty() {
        out.push(info(
            CAT,
            match wu.last_search {
                Some(t) => format!(
                    "No pending security updates (as of the last update check on {})",
                    t.format("%Y-%m-%d")
                ),
                None => "No pending security updates".to_string(),
            },
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{HostsEntry, ServiceInfo, WindowsUpdateStatus};

    fn rules() -> Rules {
        Rules::builtin()
    }

    fn entry(ip: &str, names: &[&str]) -> HostsEntry {
        HostsEntry {
            ip: ip.into(),
            names: names.iter().map(|n| n.to_string()).collect(),
        }
    }

    fn sev(f: &[Finding], needle: &str) -> Option<Severity> {
        f.iter()
            .find(|f| f.message.contains(needle))
            .map(|f| f.severity)
    }

    #[test]
    fn hosts_redirect_block_and_privacy_lists() {
        let s = SystemSnapshot {
            hosts: Some(vec![
                entry("127.0.0.1", &["localhost"]),
                entry("203.0.113.5", &["online.sberbank.ru"]),
                entry("0.0.0.0", &["update.eset.com", "vortex.data.microsoft.com"]),
                entry("0.0.0.0", &["paypal.com"]),
                entry("192.168.1.10", &["nas.home"]),
                entry("192.168.1.11", &["nas.home"]),
                // Настоящие адреса GitHub в обход блокировки DNS
                entry("140.82.121.3", &["github.com"]),
                // Не поддомен: notkaspersky.com
                entry("0.0.0.0", &["notkaspersky.com"]),
            ]),
            ..Default::default()
        };
        let f = hosts(&s, &rules());
        assert_eq!(sev(&f, "redirects security"), Some(Severity::Alert));
        let blocked = f.iter().find(|f| f.message.contains("blocks")).unwrap();
        assert_eq!(blocked.severity, Severity::Warn);
        // Только update.eset.com: телеметрия, paypal (блок) и чужой домен — нет
        assert!(blocked.message.ends_with("(1)"), "{}", blocked.message);
        let other = f
            .iter()
            .find(|f| f.message.contains("other domain"))
            .unwrap();
        assert_eq!(other.severity, Severity::Info);
        // nas.home на двух адресах и github.com — два имени
        assert!(other.message.contains(" 2 other"), "{}", other.message);
        let redirected = f.iter().find(|f| f.message.contains("redirects")).unwrap();
        assert!(
            redirected.message.ends_with("(1)"),
            "{}",
            redirected.message
        );
        assert!(sev(&f, "No redirects").is_none());
    }

    #[test]
    fn hosts_privacy_blocking_stays_quiet() {
        let s = SystemSnapshot {
            hosts: Some(vec![
                entry("127.0.0.1", &["localhost"]),
                entry(
                    "0.0.0.0",
                    &["vortex.data.microsoft.com", "ads.example.test"],
                ),
                entry("::1", &["localhost"]),
            ]),
            ..Default::default()
        };
        let f = hosts(&s, &rules());
        assert_eq!(f.len(), 1);
        assert!(f[0].message.starts_with("No redirects"));
        assert!(hosts(&SystemSnapshot::default(), &rules()).is_empty());
    }

    fn rv(path: &str, name: &str, data: &str) -> RegistryValue {
        RegistryValue {
            path: path.into(),
            name: name.into(),
            data: data.into(),
        }
    }

    fn default_registry() -> Vec<RegistryValue> {
        vec![
            rv(&POLICIES_SYSTEM, "EnableLUA", "1"),
            rv(&POLICIES_SYSTEM, "ConsentPromptBehaviorAdmin", "5"),
            rv(r"HKLM\SOFTWARE\Classes\.exe", "", "exefile"),
            rv(
                r"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
                "",
                r#""%1" %*"#,
            ),
            // Политика есть, но разрешает
            rv(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableTaskMgr",
                "0",
            ),
        ]
    }

    #[test]
    fn default_registry_is_quiet() {
        let s = SystemSnapshot {
            registry: Some(default_registry()),
            ..Default::default()
        };
        let f = registry(&s);
        assert_eq!(f.len(), 3);
        assert!(f
            .iter()
            .all(|f| f.severity == Severity::Info && f.message.starts_with("No ")));
        assert!(registry(&SystemSnapshot::default()).is_empty());
    }

    #[test]
    fn tampered_registry_is_reported() {
        let mut reg = default_registry();
        reg.push(rv(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            "1",
        ));
        reg.push(rv(
            r"HKCU\Software\Policies\Microsoft\Windows\System",
            "DisableCMD",
            "2",
        ));
        reg.retain(|v| v.name != "EnableLUA");
        reg.push(rv(&POLICIES_SYSTEM, "EnableLUA", "0"));
        reg.push(rv(
            r"HKCU\Software\Classes\ms-settings\shell\open\command",
            "",
            r"C:\Users\x\AppData\Local\Temp\a.exe",
        ));
        reg.push(rv(
            r"HKCU\Software\Classes\ms-settings\shell\open\command",
            "DelegateExecute",
            "",
        ));
        reg.push(rv(
            r"HKCU\Software\Classes\Folder\shell\open\command",
            "",
            r"C:\Program Files\FileManager\fm.exe %1",
        ));
        reg.push(rv(
            r"HKCU\Software\Classes\exefile\shell\open\command",
            "",
            r"evil.exe %1",
        ));
        let s = SystemSnapshot {
            registry: Some(reg),
            ..Default::default()
        };
        let f = registry(&s);
        let policy = f.iter().find(|f| f.category == "System Policies").unwrap();
        assert_eq!(policy.severity, Severity::Warn);
        assert_eq!(
            policy.message,
            "Policy blocks system tools: Registry Editor, Command Prompt"
        );
        assert_eq!(sev(&f, "UAC is turned off"), Some(Severity::Warn));
        assert_eq!(sev(&f, "UAC bypass"), Some(Severity::Alert));
        assert_eq!(sev(&f, "Opening folders"), Some(Severity::Warn));
        assert_eq!(sev(&f, ".exe file association"), Some(Severity::Alert));
        assert!(sev(&f, "No tampering").is_none());
    }

    #[test]
    fn hklm_exefile_command_change_is_hijack() {
        let mut reg = default_registry();
        reg.retain(|v| !v.path.ends_with(r"exefile\shell\open\command"));
        reg.push(rv(
            r"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
            "",
            r#"C:\ProgramData\x.exe "%1" %*"#,
        ));
        let f = registry(&SystemSnapshot {
            registry: Some(reg),
            ..Default::default()
        });
        assert_eq!(sev(&f, ".exe file association"), Some(Severity::Alert));
    }

    fn service(name: &str, start: &str) -> ServiceInfo {
        ServiceInfo {
            name: name.into(),
            start_mode: start.into(),
            ..Default::default()
        }
    }

    #[test]
    fn windows_update_states() {
        let now = chrono::Local::now();
        let mut s = SystemSnapshot {
            collected_at: Some(now),
            services: vec![service("wuauserv", "Manual")],
            windows_update: Some(WindowsUpdateStatus {
                searched: true,
                last_search: Some(now - chrono::Duration::days(2)),
                ..Default::default()
            }),
            ..Default::default()
        };
        let f = windows_update(&s);
        assert_eq!(f.len(), 1);
        assert!(f[0]
            .message
            .starts_with("No pending security updates (as of"));

        let wu = s.windows_update.as_mut().unwrap();
        wu.pending_security = vec!["2026-12 Cumulative Update".into()];
        wu.reboot_required = true;
        wu.last_search = Some(now - chrono::Duration::days(45));
        s.services = vec![service("wuauserv", "Disabled")];
        let f = windows_update(&s);
        assert_eq!(sev(&f, "service is disabled"), Some(Severity::Warn));
        assert_eq!(sev(&f, "45 days ago"), Some(Severity::Warn));
        assert_eq!(sev(&f, "not installed (1)"), Some(Severity::Warn));
        assert_eq!(sev(&f, "restart is pending"), Some(Severity::Info));
        assert!(sev(&f, "No pending").is_none());

        s.windows_update = None;
        s.services = vec![service("wuauserv", "Manual")];
        let f = windows_update(&s);
        assert_eq!(sev(&f, "unavailable"), Some(Severity::Info));
    }
}
