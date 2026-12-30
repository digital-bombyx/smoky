//! Настройки системы, которые меняют вредоносы: файл hosts, политики,
//! отключающие инструменты, UAC, ассоциация `.exe` и ключи обхода UAC, а
//! также состояние Windows Update. Только сбор: что подозрительно,
//! решает `smoky-analysis`.

use smoky_core::hidden;
use smoky_core::snapshot::{HostsEntry, RegistryValue, WindowsUpdateStatus};
use std::sync::LazyLock;

/// Больше записей hosts не храним: блок-листы рекламы бывают на сотни
/// тысяч строк, а анализу нужны только совпадения со списками доменов.
/// Если записей больше, снимок помечается (`hosts_truncated`).
pub const MAX_HOSTS_ENTRIES: usize = 500_000;

/// Разобрать файл hosts: `адрес имя [имя…]  # комментарий`. Второе
/// значение — записей больше предела, остаток не разобран.
pub fn parse_hosts(text: &str) -> (Vec<HostsEntry>, bool) {
    parse_hosts_max(text, MAX_HOSTS_ENTRIES)
}

fn parse_hosts_max(text: &str, max: usize) -> (Vec<HostsEntry>, bool) {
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
        if out.len() >= max {
            return (out, true);
        }
        out.push(HostsEntry {
            ip: ip.to_string(),
            names,
        });
    }
    (out, false)
}

/// Файл hosts в папке. Файла нет — записей нет: Windows работает и без
/// него. `None` — файл есть, но не прочитать.
fn read_hosts(dir: &str) -> Option<(Vec<HostsEntry>, bool)> {
    match std::fs::read(std::path::Path::new(dir).join("hosts")) {
        Ok(bytes) => Some(parse_hosts(&String::from_utf8_lossy(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some((Vec::new(), false)),
        Err(_) => None,
    }
}

/// Записи hosts и признак, что они не все. `database_path` — папка из
/// параметров TCP/IP (`DataBasePath`): если она не обычная, читаем файлы из
/// обеих. `None` — действующий файл не прочитать.
pub fn hosts(system_root: &str, database_path: Option<&str>) -> Option<(Vec<HostsEntry>, bool)> {
    let usual = format!(r"{system_root}\System32\drivers\etc");
    let moved = database_path
        .map(crate::persistence::expand_env)
        .map(|p| p.trim().trim_end_matches('\\').to_string())
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(&usual));
    let Some(dir) = moved else {
        return read_hosts(&usual);
    };
    // Только локальный диск: по сетевому пути не ходим
    if dir.get(1..3) != Some(":\\") {
        return None;
    }
    let (mut entries, mut truncated) = read_hosts(&dir)?;
    if let Some((more, cut)) = read_hosts(&usual) {
        entries.extend(more);
        truncated |= cut;
    }
    Some((entries, truncated))
}

/// Ключ и имя значения с папкой файла hosts.
pub static DATABASE_PATH: LazyLock<(String, String)> = LazyLock::new(|| {
    (
        hidden!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"),
        hidden!("DataBasePath"),
    )
});

/// Что читать из реестра. `""` в имени — значение по умолчанию. Строки хранятся
/// закодированными (`smoky_core::hidden`).
pub static REGISTRY_VALUES: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    let user_policies = hidden!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System");
    let policies = hidden!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let task_mgr = hidden!("DisableTaskMgr");
    let reg_tools = hidden!("DisableRegistryTools");
    let cmd = hidden!("DisableCMD");
    let internet = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings".to_string();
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
        DATABASE_PATH.clone(),
        (
            hidden!(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"),
            hidden!("UseLogonCredential"),
        ),
        (internet.clone(), "ProxyEnable".into()),
        (internet.clone(), "ProxyServer".into()),
        (internet, "AutoConfigURL".into()),
    ]
});

/// Ключи в HKCU\Software\Classes, через которые обходят UAC: программы,
/// которые Windows поднимает без запроса (fodhelper, eventvwr, sdclt,
/// wsreset), сначала смотрят сюда. Важно само наличие ключа, поэтому он
/// попадает в снимок, даже если значения по умолчанию нет. Свои ключи
/// Windows держит здесь только для приложений из Store (`AppX…`).
pub static USER_CLASS_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let classes = hidden!(r"HKCU\Software\Classes\");
    let command = hidden!(r"\shell\open\command");
    let mut out = vec![format!("{classes}.exe"), format!("{classes}.exe{command}")];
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

    /// Классы приложения Store для адресов `ms-windows-store:` — их открывает
    /// wsreset. Имя класса своё у каждой версии, поэтому берём его из
    /// регистрации пакета.
    fn store_classes() -> Vec<String> {
        let packages = r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        let Some(root) = crate::persistence::open_key(packages) else {
            return Vec::new();
        };
        root.enum_keys()
            .flatten()
            .filter(|p| {
                p.to_ascii_lowercase()
                    .starts_with("microsoft.windowsstore_")
            })
            .filter_map(|p| {
                root.open_subkey_with_flags(
                    format!(r"{p}\App\Capabilities\URLAssociations"),
                    winreg::enums::KEY_READ,
                )
                .and_then(|k| k.get_value::<String, _>("ms-windows-store"))
                .ok()
            })
            .filter(|c| {
                c.starts_with("AppX")
                    && c.len() < 64
                    && c.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .collect()
    }

    /// Значения и признак, что оба раздела реестра (компьютера и
    /// пользователя) доступны: иначе отсутствие ключа ничего не значит.
    pub fn registry() -> (Option<Vec<RegistryValue>>, bool) {
        let complete = [r"HKLM\SOFTWARE", r"HKCU\Software"]
            .iter()
            .all(|p| crate::persistence::open_key(p).is_some());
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
        let mut keys = USER_CLASS_KEYS.clone();
        for class in store_classes() {
            let path = format!(
                "{}{class}{}",
                hidden!(r"HKCU\Software\Classes\"),
                hidden!(r"\shell\open\command")
            );
            if !keys.iter().any(|k| k.eq_ignore_ascii_case(&path)) {
                keys.push(path);
            }
        }
        for path in &keys {
            let Some(k) = crate::persistence::open_key(path) else {
                continue;
            };
            out.push(RegistryValue {
                path: path.to_string(),
                name: String::new(),
                data: value_text(&k, "").unwrap_or_default(),
            });
            // sdclt/fodhelper: пустой DelegateExecute заставляет взять команду;
            // IsolatedCommand — вторая команда у exefile
            for name in [hidden!("DelegateExecute"), hidden!("IsolatedCommand")] {
                if let Some(data) = value_text(&k, &name) {
                    out.push(RegistryValue {
                        path: path.to_string(),
                        name,
                        data,
                    });
                }
            }
        }
        (Some(out), complete)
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
pub fn registry() -> (Option<Vec<RegistryValue>>, bool) {
    (None, false)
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
        let (e, truncated) = parse_hosts(text);
        assert_eq!(e.len(), 4);
        assert!(!truncated);
        assert_eq!(e[1].ip, "0.0.0.0");
        assert_eq!(e[1].names, vec!["update.eset.com", "eset.com"]);
        assert_eq!(e[3].names, vec!["online.sberbank.ru"]);

        // Ровно предел — не обрезано, больше — помечено
        assert!(!parse_hosts_max(text, 4).1);
        let (e, truncated) = parse_hosts_max(text, 3);
        assert_eq!((e.len(), truncated), (3, true));
    }

    #[cfg(windows)]
    #[test]
    fn registry_is_read_completely() {
        let (values, complete) = registry();
        assert!(complete);
        let values = values.unwrap();
        let (path, name) = &*DATABASE_PATH;
        assert!(values.iter().any(|v| v.path == *path && v.name == *name));
    }

    #[cfg(windows)]
    #[test]
    fn hosts_from_a_moved_folder() {
        let d = std::env::temp_dir().join(format!("smoky-hosts-{}", std::process::id()));
        let usual = d.join("System32").join("drivers").join("etc");
        let moved = d.join("moved");
        std::fs::create_dir_all(&moved).unwrap();
        let root = d.to_string_lossy().into_owned();
        // Файла нет — записей нет, это не ошибка чтения
        assert_eq!(hosts(&root, None), Some((Vec::new(), false)));
        // На месте файла папка — прочитать нельзя
        std::fs::create_dir_all(usual.join("hosts")).unwrap();
        assert_eq!(hosts(&root, None), None);
        std::fs::remove_dir(usual.join("hosts")).unwrap();

        std::fs::write(usual.join("hosts"), "192.0.2.1 a.test").unwrap();
        std::fs::write(moved.join("hosts"), "192.0.2.2 b.test").unwrap();
        let names = |path: Option<&str>| {
            let (e, _) = hosts(&root, path).unwrap();
            e.into_iter().flat_map(|e| e.names).collect::<Vec<_>>()
        };
        assert_eq!(names(None), ["a.test"]);
        assert_eq!(names(Some(&usual.to_string_lossy())), ["a.test"]);
        assert_eq!(names(Some(&moved.to_string_lossy())), ["b.test", "a.test"]);
        assert_eq!(hosts(&root, Some(r"\\server\share")), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
