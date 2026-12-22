//! Настройки системы, которые меняют вредоносы: файл hosts, политики,
//! отключающие инструменты, UAC, ассоциация `.exe` и ключи обхода UAC, а
//! также состояние Windows Update. Только сбор: что подозрительно,
//! решает `smoky-analysis`.

use smoky_core::hidden;
use smoky_core::snapshot::{HostsEntry, RegistryValue, WindowsUpdateStatus};
use std::sync::LazyLock;

/// Больше записей hosts не храним: блок-листы рекламы бывают на сотни
/// тысяч строк, а анализу нужны только совпадения со списками доменов.
pub const MAX_HOSTS_ENTRIES: usize = 500_000;

/// Разобрать файл hosts: `адрес имя [имя…]  # комментарий`.
pub fn parse_hosts(text: &str) -> Vec<HostsEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        let names: Vec<String> = parts
            .map(|n| n.trim_end_matches('.').to_lowercase())
            .collect();
        if names.is_empty() || ip.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        out.push(HostsEntry {
            ip: ip.to_string(),
            names,
        });
        if out.len() >= MAX_HOSTS_ENTRIES {
            break;
        }
    }
    out
}

/// Записи hosts. `None` — файл не прочитать.
pub fn hosts(system_root: &str) -> Option<Vec<HostsEntry>> {
    let path = std::path::Path::new(system_root).join(r"System32\drivers\etc\hosts");
    let bytes = std::fs::read(path).ok()?;
    Some(parse_hosts(&String::from_utf8_lossy(&bytes)))
}

/// Что читать из реестра. `""` в имени — значение по умолчанию; для
/// ключей обхода UAC важно само наличие ключа, поэтому он попадает в
/// снимок, даже если значения по умолчанию нет. Строки хранятся
/// закодированными (`smoky_core::hidden`).
pub static REGISTRY_VALUES: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    let user_policies = hidden!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System");
    let policies = hidden!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let task_mgr = hidden!("DisableTaskMgr");
    let reg_tools = hidden!("DisableRegistryTools");
    let cmd = hidden!("DisableCMD");
    vec![
        (user_policies.clone(), task_mgr.clone()),
        (user_policies, reg_tools.clone()),
        (policies.clone(), task_mgr),
        (policies.clone(), reg_tools),
        (
            hidden!(r"HKCU\Software\Policies\Microsoft\Windows\System"),
            cmd.clone(),
        ),
        (
            hidden!(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"),
            cmd,
        ),
        (policies.clone(), hidden!("EnableLUA")),
        (policies, hidden!("ConsentPromptBehaviorAdmin")),
        (hidden!(r"HKLM\SOFTWARE\Classes\.exe"), String::new()),
        (
            hidden!(r"HKLM\SOFTWARE\Classes\exefile\shell\open\command"),
            String::new(),
        ),
    ]
});

/// Ключи в HKCU\Software\Classes, через которые обходят UAC: программы,
/// которые Windows поднимает без запроса (fodhelper, eventvwr, sdclt,
/// wsreset), сначала смотрят сюда. Своих ключей там у Windows нет.
pub static USER_CLASS_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let classes = hidden!(r"HKCU\Software\Classes\");
    let command = hidden!(r"\shell\open\command");
    let mut out = vec![format!("{classes}.exe")];
    for class in [
        hidden!("exefile"),
        hidden!("ms-settings"),
        hidden!("mscfile"),
        hidden!("Folder"),
        hidden!("Launcher.SystemSettings"),
        hidden!("AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2"),
    ] {
        out.push(format!("{classes}{class}{command}"));
    }
    out
});

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::types::FromRegValue;

    fn value_text(k: &winreg::RegKey, name: &str) -> Option<String> {
        let v = k.get_raw_value(name).ok()?;
        match v.vtype {
            winreg::enums::RegType::REG_DWORD => {
                u32::from_reg_value(&v).ok().map(|n| n.to_string())
            }
            winreg::enums::RegType::REG_QWORD => {
                u64::from_reg_value(&v).ok().map(|n| n.to_string())
            }
            _ => String::from_reg_value(&v).ok(),
        }
    }

    pub fn registry() -> Option<Vec<RegistryValue>> {
        let mut out = Vec::new();
        for (path, name) in REGISTRY_VALUES.iter() {
            let Some(k) = crate::persistence::open_key(path) else {
                continue;
            };
            if let Some(data) = value_text(&k, name) {
                out.push(RegistryValue {
                    path: path.to_string(),
                    name: name.to_string(),
                    data,
                });
            }
        }
        for path in USER_CLASS_KEYS.iter() {
            let Some(k) = crate::persistence::open_key(path) else {
                continue;
            };
            out.push(RegistryValue {
                path: path.to_string(),
                name: String::new(),
                data: value_text(&k, "").unwrap_or_default(),
            });
            // sdclt/fodhelper: пустой DelegateExecute заставляет взять команду
            if let Some(de) = value_text(&k, &hidden!("DelegateExecute")) {
                out.push(RegistryValue {
                    path: path.to_string(),
                    name: hidden!("DelegateExecute"),
                    data: de,
                });
            }
        }
        Some(out)
    }

    /// Категории Windows Update: обновления безопасности и критические.
    const SECURITY: &str = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
    const CRITICAL: &str = "e6cf1350-c01b-414d-a61f-263d14d133b4";
    /// Обновления определений (антивирусные базы) не считаем.
    const DEFINITIONS: &str = "e0789628-ce08-4437-be74-2495b842f43b";

    fn reboot_required() -> bool {
        crate::persistence::open_key(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        )
        .is_some()
    }

    /// Дата OLE (дни от 30.12.1899, UTC) → местное время.
    fn ole_date(days: f64) -> Option<chrono::DateTime<chrono::Local>> {
        if !days.is_finite() || days <= 1.0 {
            return None;
        }
        let secs = ((days - 25569.0) * 86400.0).round() as i64;
        chrono::DateTime::from_timestamp(secs, 0).map(|t| t.with_timezone(&chrono::Local))
    }

    fn last_search() -> Option<chrono::DateTime<chrono::Local>> {
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
        use windows::Win32::System::UpdateAgent::{AutomaticUpdates, IAutomaticUpdates2};
        use windows::Win32::System::Variant::VT_DATE;
        unsafe {
            let au: IAutomaticUpdates2 =
                CoCreateInstance(&AutomaticUpdates, None, CLSCTX_ALL).ok()?;
            let v = au.Results().ok()?.LastSearchSuccessDate().ok()?;
            let inner = &v.Anonymous.Anonymous;
            if inner.vt != VT_DATE {
                return None;
            }
            ole_date(inner.Anonymous.date)
        }
    }

    /// Поиск по локальной базе агента (SetOnline(false)): без сети и без
    /// запуска установки, результат — на момент последней проверки
    /// обновлений самой Windows.
    fn search() -> Option<(Vec<String>, u32)> {
        use windows::core::BSTR;
        use windows::Win32::Foundation::VARIANT_FALSE;
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
        use windows::Win32::System::UpdateAgent::{IUpdateSession, UpdateSession};
        unsafe {
            let session: IUpdateSession =
                CoCreateInstance(&UpdateSession, None, CLSCTX_ALL).ok()?;
            let searcher = session.CreateUpdateSearcher().ok()?;
            searcher.SetOnline(VARIANT_FALSE).ok()?;
            let result = searcher
                .Search(&BSTR::from(
                    "IsInstalled=0 and IsHidden=0 and Type='Software'",
                ))
                .ok()?;
            let updates = result.Updates().ok()?;
            let mut security = Vec::new();
            let mut other = 0u32;
            for i in 0..updates.Count().unwrap_or(0) {
                let Ok(u) = updates.get_Item(i) else { continue };
                let mut cats = Vec::new();
                if let Ok(c) = u.Categories() {
                    for j in 0..c.Count().unwrap_or(0) {
                        if let Ok(id) = c.get_Item(j).and_then(|c| c.CategoryID()) {
                            cats.push(id.to_string().to_ascii_lowercase());
                        }
                    }
                }
                if cats.iter().any(|c| c == DEFINITIONS) {
                    continue;
                }
                if cats.iter().any(|c| c == SECURITY || c == CRITICAL) {
                    security.push(u.Title().map(|t| t.to_string()).unwrap_or_default());
                } else {
                    other += 1;
                }
            }
            Some((security, other))
        }
    }

    pub fn windows_update() -> Option<WindowsUpdateStatus> {
        // Агент обновлений иногда отвечает долго (служба занята своей
        // проверкой): ждём не больше минуты, поток оставляем доживать.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            crate::com_init();
            let found = search();
            let _ = tx.send((found, last_search()));
        });
        let (found, last_search) = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .unwrap_or((None, None));
        let reboot_required = reboot_required();
        if found.is_none() && last_search.is_none() && !reboot_required {
            return None;
        }
        let searched = found.is_some();
        let (pending_security, pending_other) = found.unwrap_or_default();
        Some(WindowsUpdateStatus {
            pending_security,
            pending_other,
            reboot_required,
            last_search,
            searched,
        })
    }
}

#[cfg(windows)]
pub use imp::{registry, windows_update};

#[cfg(not(windows))]
pub fn registry() -> Option<Vec<RegistryValue>> {
    None
}

#[cfg(not(windows))]
pub fn windows_update() -> Option<WindowsUpdateStatus> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_parsing() {
        let text = "# Copyright (c) Microsoft\r\n\
                    #\t127.0.0.1       localhost\r\n\
                    127.0.0.1 localhost\r\n\
                    0.0.0.0\tupdate.eset.com  ESET.com. # blocked\r\n\
                    \r\n\
                    not-an-ip example.test\r\n\
                    ::1 ip6-localhost\r\n\
                    203.0.113.7 online.sberbank.ru\n";
        let e = parse_hosts(text);
        assert_eq!(e.len(), 4);
        assert_eq!(e[1].ip, "0.0.0.0");
        assert_eq!(e[1].names, vec!["update.eset.com", "eset.com"]);
        assert_eq!(e[3].names, vec!["online.sberbank.ru"]);
    }
}
