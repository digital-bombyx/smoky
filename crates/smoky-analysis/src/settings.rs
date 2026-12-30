//! Настройки системы, которые меняют вредоносы: файл hosts (блокировка
//! антивирусов, фарминг), политики, запрещающие диспетчер задач и
//! редактор реестра, UAC и ключи его обхода, ассоциация `.exe`, а также
//! неустановленные обновления безопасности Windows.

use serde::Serialize;
use smoky_core::hidden;
use smoky_core::snapshot::{source, RegistryValue, SystemSnapshot};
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
/// * сам файл перенесён в другую папку (`DataBasePath`) — WARN;
/// * заблокирован банк или учётная запись — INFO: так делают и сами
///   пользователи;
/// * прочие перенаправления на конкретные адреса — INFO для сверки
///   (так делают и разработчики, и вредоносы).
pub fn hosts(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "Hosts File";
    let mut out = Vec::new();
    if let Some(v) = moved_hosts(snapshot) {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Hosts file location is changed in the registry: Windows reads it from {}",
                    v.data
                ),
            )
            .with_mitre(mitre(&["T1565.001"]))
            .with_data(v),
        );
    }
    let Some(entries) = &snapshot.hosts else {
        out.push(info(CAT, "Hosts file could not be read"));
        return out;
    };
    let h = &rules.hosts;
    let mut redirected = Vec::new();
    let mut blocked = Vec::new();
    let mut blocked_sensitive = Vec::new();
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
                (true, Some(m)) => {
                    let list = if security.is_some() {
                        &mut blocked
                    } else {
                        &mut blocked_sensitive
                    };
                    list.push(HostsHit {
                        name,
                        ip: &e.ip,
                        matches: m,
                    });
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
    if !blocked_sensitive.is_empty() {
        out.push(
            info(
                CAT,
                format!(
                    "Hosts file blocks bank or account domains ({}) — verify",
                    distinct(&blocked_sensitive)
                ),
            )
            .with_data(&blocked_sensitive),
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
    if redirected.is_empty() && blocked.is_empty() && blocked_sensitive.is_empty() {
        out.push(info(
            CAT,
            "No redirects or blocks of antivirus, update, bank or account domains in hosts",
        ));
    }
    out
}

/// Папка файла hosts в параметрах TCP/IP, если она не обычная.
fn moved_hosts(snapshot: &SystemSnapshot) -> Option<&RegistryValue> {
    let v = snapshot
        .registry
        .iter()
        .flatten()
        .find(|v| v.name.eq_ignore_ascii_case(&hidden!("DataBasePath")))?;
    let dir = crate::checks::expand_vars(v.data.trim(), &snapshot.env);
    let dir = dir.trim_end_matches('\\');
    let usual = format!(r"{}\System32\drivers\etc", snapshot.env.system_root);
    (!dir.is_empty() && !dir.eq_ignore_ascii_case(&usual)).then_some(v)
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
/// Параметры (Launcher.SystemSettings). Класс Store, который читает
/// wsreset, проверяет [`store_class_is_normal`].
static UAC_BYPASS_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hidden!("ms-settings"),
        hidden!("mscfile"),
        hidden!("launcher.systemsettings"),
    ]
});

/// Обработчики запуска приложений Store (`windows.system.launcher.dll`):
/// их Windows сама прописывает в `DelegateExecute` классов `AppX…`.
const STORE_HANDLERS: &[&str] = &[
    "{4ED3A719-CEA8-4BD9-910D-E252F997AFC2}",
    "{BFEC0C93-0B7D-4F2C-B09C-AFFFC4BDAE78}",
    "{A56A841F-E974-45C1-8001-7E3F8A085917}",
];

/// Ключ команды класса `AppX…` такой, каким его создаёт Windows. Само его
/// наличие ни о чём не говорит: он есть у каждого приложения Store. Обход
/// UAC подставляет свою команду или обработчик.
fn store_class_is_normal(snapshot: &SystemSnapshot, reg: &[RegistryValue], path: &str) -> bool {
    let command = value(reg, path, "").map_or("", |v| v.data.trim());
    // Программа из пакета: папка WindowsApps закрыта для записи
    let packaged = || {
        let exe = crate::winpath::exe_of_cmdline(command).to_lowercase();
        let apps = format!(
            r"{}\windowsapps\",
            snapshot.env.program_files.to_lowercase()
        );
        !snapshot.env.program_files.is_empty() && exe.starts_with(&apps) && !exe.contains("..")
    };
    match value(reg, path, &hidden!("DelegateExecute")) {
        None => command.is_empty(),
        Some(d) => {
            STORE_HANDLERS
                .iter()
                .any(|h| d.data.trim().eq_ignore_ascii_case(h))
                && (command.is_empty() || packaged())
        }
    }
}

/// Класс в `HKCU\Software\Classes\<класс>\…`, в нижнем регистре.
fn user_class(path: &str) -> Option<String> {
    let rest = path.get(USER_CLASSES.len()..)?;
    if !path[..USER_CLASSES.len()].eq_ignore_ascii_case(&USER_CLASSES) {
        return None;
    }
    Some(rest.split('\\').next()?.to_ascii_lowercase())
}

/// Адрес на этом же компьютере: `127.0.0.1:8080`, `http://localhost`.
fn is_local_address(address: &str) -> bool {
    let a = address.trim().to_ascii_lowercase();
    let a = a.split_once("://").map_or(a.as_str(), |(_, rest)| rest);
    let host = a.split('/').next().unwrap_or_default();
    // `127.0.0.1@evil.test` — это evil.test
    let host = host.rsplit('@').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Системный прокси пользователя: через чужой прокси можно читать и
/// подменять трафик. Прокси на этом компьютере — обычно VPN-клиент.
fn proxy(reg: &[RegistryValue]) -> Vec<Finding> {
    let get = |name: &str| {
        values_named(reg, name)
            .first()
            .map(|v| v.data.trim())
            .filter(|d| !d.is_empty())
    };
    let mut out = Vec::new();
    let mut add = |address: &str, local: bool, near: &str, far: &str| {
        let shown = smoky_core::redact::command_line(address);
        out.push(if local {
            info("System Proxy", format!("{near}: {shown}"))
        } else {
            Finding::new("System Proxy", Severity::Warn, format!("{far}: {shown}"))
                .with_mitre(mitre(&["T1090", "T1557"]))
        });
    };
    if let Some(server) = get("ProxyServer").filter(|_| get("ProxyEnable") == Some("1")) {
        // `http=адрес;https=адрес` или один адрес на всё
        let local = server
            .split(';')
            .filter(|p| !p.trim().is_empty())
            .all(|p| is_local_address(p.split_once('=').map_or(p, |(_, a)| a)));
        add(
            server,
            local,
            "System proxy is a program on this computer",
            "System proxy sends traffic through another computer",
        );
    }
    if let Some(url) = get("AutoConfigURL") {
        add(
            url,
            is_local_address(url),
            "Proxy settings come from a program on this computer",
            "Proxy settings come from a script at another address",
        );
    }
    out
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
        .filter(|v| {
            user_class(&v.path).is_some_and(|c| {
                UAC_BYPASS_KEYS.contains(&c)
                    || (c.starts_with("appx") && !store_class_is_normal(snapshot, reg, &v.path))
            })
        })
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

    // WDigest хранит пароль вошедшего пользователя в памяти открытым
    // текстом; в Windows 8.1 и новее это включают только нарочно
    if let Some(v) = values_named(reg, &hidden!("UseLogonCredential"))
        .into_iter()
        .find(|v| v.data.trim() == "1")
    {
        out.push(
            Finding::new(
                "Credential Protection",
                Severity::Warn,
                "Windows keeps the signed-in user's password in memory in plain text (WDigest)",
            )
            .with_mitre(mitre(&["T1112", "T1003.001"]))
            .with_data(v),
        );
    }
    out.extend(proxy(reg));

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
    // В HKCU этих ключей обычно нет, но пустой ключ (`OpenWithProgids`) или
    // обычные значения после «починки ассоциаций» ничего не меняют
    hijack.extend(reg.iter().filter(|v| {
        let Some(class) = user_class(&v.path) else {
            return false;
        };
        let data = v.data.trim();
        if data.is_empty() || (class != ".exe" && class != exefile) {
            return false;
        }
        if class == ".exe" && v.path.len() == USER_CLASSES.len() + class.len() {
            // Сам ключ `.exe`: значение по умолчанию — имя класса
            return v.name.is_empty() && !data.eq_ignore_ascii_case(&exefile);
        }
        // Ключ команды: `DelegateExecute` здесь не бывает вовсе
        v.name.eq_ignore_ascii_case(&hidden!("DelegateExecute")) || norm(data) != r#""%1" %*"#
    }));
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
    if snapshot.is_unread(source::REGISTRY) {
        // Часть ключей не открылась: «ничего не найдено» было бы неправдой
        out.retain(|f| f.severity != Severity::Info);
        out.push(info(
            "System Policies",
            "Some registry keys could not be read: policies, UAC and file associations were checked only in part",
        ));
    }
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
    if !wu.searched {
        out.push(info(
            CAT,
            "The search for missing security updates didn't finish: their state is unknown",
        ));
    } else if wu.pending_security.is_empty() {
        out.push(info(
            CAT,
            match wu.last_search {
                Some(t) => format!(
                    "No pending security updates (as of the last update check on {})",
                    t.format("%Y-%m-%d")
                ),
                // Обновления ещё не искали: пустой список ничего не значит
                None => "Windows has no record of a successful update check: missing security updates are unknown".to_string(),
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
        // paypal.com заблокирован: не тревога, но и не «блокировок нет»
        assert_eq!(sev(&f, "blocks bank"), Some(Severity::Info));
    }

    #[test]
    fn hosts_blocked_bank_is_not_reported_as_absent() {
        let s = SystemSnapshot {
            hosts: Some(vec![entry("0.0.0.0", &["paypal.com", "www.paypal.com"])]),
            ..Default::default()
        };
        let f = hosts(&s, &rules());
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(
            f[0].message,
            "Hosts file blocks bank or account domains (2) — verify"
        );
    }

    #[test]
    fn hosts_steam_unblocking_is_not_pharming() {
        let s = SystemSnapshot {
            hosts: Some(vec![entry(
                "203.0.113.9",
                &["steamcommunity.com", "store.steampowered.com"],
            )]),
            ..Default::default()
        };
        let f = hosts(&s, &rules());
        assert!(f.iter().all(|f| f.severity == Severity::Info), "{f:#?}");
        // Но перенаправление видно
        assert_eq!(sev(&f, "2 other domain"), Some(Severity::Info));
    }

    #[test]
    fn hosts_moved_to_another_folder() {
        let snap = |dir: &str| SystemSnapshot {
            env: smoky_core::snapshot::EnvPaths {
                system_root: r"C:\Windows".into(),
                ..Default::default()
            },
            hosts: Some(Vec::new()),
            registry: Some(vec![rv(
                &hidden!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"),
                &hidden!("DataBasePath"),
                dir,
            )]),
            ..Default::default()
        };
        for usual in [
            r"%SystemRoot%\System32\drivers\etc",
            r"C:\WINDOWS\system32\drivers\etc\",
            "",
        ] {
            let f = hosts(&snap(usual), &rules());
            assert!(f.iter().all(|f| f.severity == Severity::Info), "{usual}");
        }
        let mut s = snap(r"C:\ProgramData\net");
        let f = hosts(&s, &rules());
        assert_eq!(sev(&f, "location is changed"), Some(Severity::Warn));
        // И когда сам файл там не прочитать
        s.hosts = None;
        let f = hosts(&s, &rules());
        assert_eq!(sev(&f, "location is changed"), Some(Severity::Warn));
        assert_eq!(sev(&f, "could not be read"), Some(Severity::Info));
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
        // Файл не прочитан — это не «ничего нет»
        let f = hosts(&SystemSnapshot::default(), &rules());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].message, "Hosts file could not be read");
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

    /// Находки по реестру с добавленными значениями.
    fn with_values(extra: Vec<RegistryValue>) -> Vec<Finding> {
        let mut reg = default_registry();
        reg.extend(extra);
        registry(&SystemSnapshot {
            env: smoky_core::snapshot::EnvPaths {
                system_root: r"C:\Windows".into(),
                program_files: r"C:\Program Files".into(),
                ..Default::default()
            },
            registry: Some(reg),
            ..Default::default()
        })
    }

    #[test]
    fn store_class_contents_decide() {
        let delegate = hidden!("DelegateExecute");
        for class in [
            hidden!("AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2"),
            "AppXfvdy2xs18pcp2dv99rrcxe3kqmx56dq6".to_string(),
        ] {
            let key = format!(r"{}{class}\shell\open\command", *USER_CLASSES);
            let run = |command: &str, handler: Option<&str>| {
                let mut v = vec![rv(&key, "", command)];
                v.extend(handler.map(|h| rv(&key, &delegate, h)));
                sev(&with_values(v), "UAC bypass")
            };
            // Так ключ выглядит на чистой системе
            assert_eq!(run("", None), None);
            for h in STORE_HANDLERS {
                assert_eq!(run("", Some(h)), None);
                assert_eq!(run("", Some(&h.to_lowercase())), None);
            }
            let app = r#""C:\Program Files\WindowsApps\Vendor.App_1.0_x64__abc\app.exe" "%1""#;
            assert_eq!(run(app, Some(STORE_HANDLERS[1])), None);

            // Подмена
            let evil = r"C:\Users\x\a.exe";
            for (command, handler) in [
                (evil, None),
                (evil, Some("")),
                (evil, Some(STORE_HANDLERS[0])),
                (evil, Some(STORE_HANDLERS[1])),
                (app, Some("")),
                ("", Some("")),
                ("", Some("{11111111-2222-3333-4444-555555555555}")),
                (
                    r"C:\Program Files\WindowsApps\..\..\Users\x\a.exe",
                    Some(STORE_HANDLERS[1]),
                ),
            ] {
                assert_eq!(
                    run(command, handler),
                    Some(Severity::Alert),
                    "{command} {handler:?}"
                );
            }
        }
        // У остальных ключей обхода важно само наличие
        let key = format!(r"{}{}", *USER_CLASSES, r"ms-settings\shell\open\command");
        let f = with_values(vec![rv(&key, "", "")]);
        assert_eq!(sev(&f, "UAC bypass"), Some(Severity::Alert));
    }

    #[test]
    fn exe_association_in_hkcu() {
        let delegate = hidden!("DelegateExecute");
        let isolated = hidden!("IsolatedCommand");
        let run = |sub: &str, name: &str, data: &str| {
            let key = format!("{}{sub}", *USER_CLASSES);
            sev(&with_values(vec![rv(&key, name, data)]), "association is")
        };
        let exe_command = r".exe\shell\open\command";
        let class_command = r"exefile\shell\open\command";
        for (sub, name, data) in [
            (".exe", "", ""),
            (".exe", "", "exefile"),
            (".exe", "", "ExeFile "),
            (exe_command, "", ""),
            (class_command, "", ""),
            (class_command, "", r#""%1"  %*"#),
            (class_command, isolated.as_str(), r#""%1" %*"#),
            (class_command, delegate.as_str(), ""),
        ] {
            assert_eq!(run(sub, name, data), None, "{sub} {name} {data}");
        }
        for (sub, name, data) in [
            (".exe", "", "secfile"),
            (exe_command, "", r#"C:\Users\x\a.exe "%1" %*"#),
            (class_command, "", r#"C:\Users\x\a.exe "%1" %*"#),
            (class_command, isolated.as_str(), r#"a.exe "%1" %*"#),
            (
                class_command,
                delegate.as_str(),
                "{11111111-2222-3333-4444-555555555555}",
            ),
        ] {
            assert_eq!(
                run(sub, name, data),
                Some(Severity::Alert),
                "{sub} {name} {data}"
            );
        }
    }

    #[test]
    fn partly_read_registry_is_not_all_clear() {
        let mut s = SystemSnapshot {
            registry: Some(default_registry()),
            unread: vec![source::REGISTRY.into()],
            ..Default::default()
        };
        let f = registry(&s);
        assert_eq!(f.len(), 1, "{f:#?}");
        assert!(f[0].message.starts_with("Some registry keys"));
        // Найденное остаётся
        let key = format!("{}.exe", *USER_CLASSES);
        s.registry.as_mut().unwrap().push(rv(&key, "", "secfile"));
        assert_eq!(sev(&registry(&s), "association is"), Some(Severity::Alert));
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

        // Обновления ни разу не искали: пустой список ничего не значит
        s.services = vec![service("wuauserv", "Manual")];
        s.windows_update = Some(WindowsUpdateStatus {
            searched: true,
            ..Default::default()
        });
        let f = windows_update(&s);
        assert_eq!(sev(&f, "no record"), Some(Severity::Info));
        assert!(sev(&f, "No pending").is_none());

        // Поиск не уложился в срок, известно только о перезагрузке
        s.windows_update = Some(WindowsUpdateStatus {
            reboot_required: true,
            ..Default::default()
        });
        let f = windows_update(&s);
        assert_eq!(sev(&f, "didn't finish"), Some(Severity::Info));
        assert_eq!(sev(&f, "restart is pending"), Some(Severity::Info));

        s.windows_update = None;
        let f = windows_update(&s);
        assert_eq!(sev(&f, "unavailable"), Some(Severity::Info));
    }

    #[test]
    fn proxy_and_wdigest() {
        let v = |name: &str, data: &str| RegistryValue {
            path: r"HKCU\X".into(),
            name: name.into(),
            data: data.into(),
        };
        let level = |values: &[(&str, &str)]| {
            let reg: Vec<_> = values.iter().map(|(n, d)| v(n, d)).collect();
            proxy(&reg).first().map(|f| f.severity)
        };
        let on = ("ProxyEnable", "1");
        for (server, want) in [
            ("127.0.0.1:10808", Severity::Info),
            ("http=127.0.0.1:1;https=localhost:2", Severity::Info),
            ("socks=[::1]:9050", Severity::Info),
            ("http=127.0.0.1:1;https=203.0.113.5:8080", Severity::Warn),
            ("127.0.0.1@evil.test:80", Severity::Warn),
            ("proxy.corp.test:3128", Severity::Warn),
        ] {
            assert_eq!(
                level(&[on, ("ProxyServer", server)]),
                Some(want),
                "{server}"
            );
        }
        assert_eq!(
            level(&[("ProxyEnable", "0"), ("ProxyServer", "evil.test:80")]),
            None
        );
        assert_eq!(
            level(&[("AutoConfigURL", "http://evil.test/p.pac")]),
            Some(Severity::Warn)
        );
        let snapshot = SystemSnapshot {
            registry: Some(vec![v("UseLogonCredential", "1")]),
            ..Default::default()
        };
        assert!(registry(&snapshot)
            .iter()
            .any(|f| f.category == "Credential Protection" && f.severity == Severity::Warn));
    }
}
