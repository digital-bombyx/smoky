//! Точки закрепления: Run/RunOnce (аналог `Get-IRAutoruns`), службы и
//! расширенный автозапуск (аналог `Get-IRExtendedPersistence`): Winlogon,
//! IFEO, папки автозагрузки, профили PowerShell, COM в HKCU.
//! BITS-задания пока не собираются: им нужен COM (IBackgroundCopyManager).
//!
//! Службы читаются из реестра (`HKLM\SYSTEM\CurrentControlSet\Services`),
//! без WMI: это быстрее и не требует COM. Состояние (Running/Stopped)
//! реестр не хранит — оно появится, когда понадобится анализу.

use chrono::{DateTime, Local};
use smoky_core::snapshot::{
    AutorunEntry, ComEntry, ExtendedPersistence, IfeoEntry, PsProfile, ServiceInfo, StartupItem,
    WinlogonInfo,
};
use std::path::Path;

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    /// `HKLM\SOFTWARE\...` → (корень, подключ)
    fn open(path: &str) -> Option<RegKey> {
        let (hive, sub) = path.split_once('\\')?;
        let root = match hive.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => RegKey::predef(HKEY_LOCAL_MACHINE),
            "HKCU" | "HKEY_CURRENT_USER" => RegKey::predef(HKEY_CURRENT_USER),
            _ => return None,
        };
        root.open_subkey_with_flags(sub, KEY_READ).ok()
    }

    pub fn run_keys(keys: &[String]) -> Vec<AutorunEntry> {
        let mut out = Vec::new();
        for key in keys {
            let Some(k) = open(key) else { continue };
            for (name, value) in k.enum_values().flatten() {
                out.push(AutorunEntry {
                    key: key.clone(),
                    name,
                    value: value.to_string(),
                });
            }
        }
        out
    }

    fn start_mode(start: u32) -> &'static str {
        match start {
            0 => "Boot",
            1 => "System",
            2 => "Auto",
            3 => "Manual",
            4 => "Disabled",
            _ => "Unknown",
        }
    }

    pub fn services() -> Vec<ServiceInfo> {
        let Some(root) = open(r"HKLM\SYSTEM\CurrentControlSet\Services") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for name in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            // Только Win32-службы (Type & 0x30), без драйверов
            let ty: u32 = k.get_value("Type").unwrap_or(0);
            if ty & 0x30 == 0 {
                continue;
            }
            let raw: String = k.get_value("ImagePath").unwrap_or_default();
            // ImagePath — REG_EXPAND_SZ: winreg отдаёт его с нераскрытыми
            // %SystemRoot% и т.п., а Win32_Service в IRScout — раскрытым
            let path_name = expand_env(&raw);
            out.push(ServiceInfo {
                display_name: k.get_value("DisplayName").unwrap_or_default(),
                path_name,
                start_name: k.get_value("ObjectName").unwrap_or_default(),
                start_mode: start_mode(k.get_value("Start").unwrap_or(99)).into(),
                state: String::new(),
                name,
            });
        }
        out
    }

    pub fn winlogon() -> Option<WinlogonInfo> {
        let k = open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")?;
        Some(WinlogonInfo {
            shell: k.get_value("Shell").unwrap_or_default(),
            userinit: k.get_value("Userinit").unwrap_or_default(),
        })
    }

    pub fn ifeo() -> Vec<IfeoEntry> {
        let Some(root) =
            open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
        else {
            return Vec::new();
        };
        root.enum_keys()
            .flatten()
            .filter_map(|target| {
                let k = root.open_subkey_with_flags(&target, KEY_READ).ok()?;
                let debugger: String = k.get_value("Debugger").ok()?;
                Some(IfeoEntry { target, debugger })
            })
            .collect()
    }

    /// Первые 500 CLSID в HKCU с InprocServer32.
    pub fn com() -> Vec<ComEntry> {
        let Some(root) = open(r"HKCU\Software\Classes\CLSID") else {
            return Vec::new();
        };
        root.enum_keys()
            .flatten()
            .take(500)
            .filter_map(|clsid| {
                let k = root
                    .open_subkey_with_flags(format!(r"{clsid}\InprocServer32"), KEY_READ)
                    .ok()?;
                let dll: String = k.get_value("").ok()?;
                (!dll.is_empty()).then_some(ComEntry { clsid, dll })
            })
            .collect()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn run_keys(_keys: &[String]) -> Vec<AutorunEntry> {
        Vec::new()
    }
    pub fn services() -> Vec<ServiceInfo> {
        Vec::new()
    }
    pub fn winlogon() -> Option<WinlogonInfo> {
        None
    }
    pub fn ifeo() -> Vec<IfeoEntry> {
        Vec::new()
    }
    pub fn com() -> Vec<ComEntry> {
        Vec::new()
    }
}

/// Раскрыть `%VAR%` из окружения процесса; неизвестные переменные остаются
/// как есть. Префикс `\SystemRoot\` (так пишут пути драйверов) тоже раскрывается.
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    if out.is_char_boundary(12)
        && out.len() >= 12
        && out[..12].eq_ignore_ascii_case(r"\SystemRoot\")
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        out = format!(r"{root}\{}", &out[12..]);
    }
    out
}

/// Записи из ключей Run/RunOnce (список ключей — из правил).
pub fn run_keys(keys: &[String]) -> Vec<AutorunEntry> {
    imp::run_keys(keys)
}

/// Win32-службы из реестра.
pub fn services() -> Vec<ServiceInfo> {
    imp::services()
}

fn modified(meta: &std::fs::Metadata) -> Option<DateTime<Local>> {
    meta.modified().ok().map(DateTime::<Local>::from)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Файлы в папках автозагрузки пользователя и всех пользователей.
pub fn startup_items() -> Vec<StartupItem> {
    let mut dirs = Vec::new();
    if let Some(appdata) = env("APPDATA") {
        dirs.push(format!(
            r"{appdata}\Microsoft\Windows\Start Menu\Programs\Startup"
        ));
    }
    if let Some(pd) = env("ProgramData") {
        dirs.push(format!(
            r"{pd}\Microsoft\Windows\Start Menu\Programs\Startup"
        ));
    }
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if !meta.is_file() || name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let extension = Path::new(&name)
                .extension()
                .map(|x| format!(".{}", x.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            out.push(StartupItem {
                folder: dir.clone(),
                name,
                extension,
                last_write: modified(&meta),
            });
        }
    }
    out
}

/// Профили PowerShell 7 и Windows PowerShell — выполняются при каждом старте шелла.
pub fn ps_profiles() -> Vec<PsProfile> {
    let mut paths = Vec::new();
    let mut homes = Vec::new();
    if let Some(sr) = env("SystemRoot") {
        homes.push(format!(r"{sr}\System32\WindowsPowerShell\v1.0"));
    }
    if let Some(pf) = env("ProgramFiles") {
        homes.push(format!(r"{pf}\PowerShell\7"));
    }
    for home in homes {
        paths.push(format!(r"{home}\profile.ps1"));
        paths.push(format!(r"{home}\Microsoft.PowerShell_profile.ps1"));
    }
    if let Some(profile) = env("USERPROFILE") {
        for sub in ["PowerShell", "WindowsPowerShell"] {
            paths.push(format!(r"{profile}\Documents\{sub}\profile.ps1"));
            paths.push(format!(
                r"{profile}\Documents\{sub}\Microsoft.PowerShell_profile.ps1"
            ));
        }
    }
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| {
            let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
            Some(PsProfile {
                size_bytes: meta.len(),
                last_write: modified(&meta),
                path,
            })
        })
        .collect()
}

/// Все расширенные точки закрепления.
pub fn extended() -> ExtendedPersistence {
    ExtendedPersistence {
        winlogon: imp::winlogon(),
        ifeo: imp::ifeo(),
        startup: startup_items(),
        ps_profiles: ps_profiles(),
        com: imp::com(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_env_vars() {
        std::env::set_var("SMOKY_TEST_ROOT", r"C:\Windows");
        assert_eq!(
            expand_env(r"%SMOKY_TEST_ROOT%\system32\svchost.exe -k netsvcs"),
            r"C:\Windows\system32\svchost.exe -k netsvcs"
        );
        assert_eq!(
            expand_env("%NO_SUCH_VAR_SMOKY%\\x"),
            "%NO_SUCH_VAR_SMOKY%\\x"
        );
        assert_eq!(expand_env("100% sure"), "100% sure");
    }
}
