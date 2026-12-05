//! Точки закрепления: Run/RunOnce (аналог `Get-IRAutoruns`) и службы.
//!
//! Службы читаются из реестра (`HKLM\SYSTEM\CurrentControlSet\Services`),
//! без WMI: это быстрее и не требует COM. Состояние (Running/Stopped)
//! реестр не хранит — оно появится, когда понадобится анализу.

use smoky_core::snapshot::{AutorunEntry, ServiceInfo};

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
            let path_name: String = k.get_value("ImagePath").unwrap_or_default();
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
}

/// Записи из ключей Run/RunOnce (список ключей — из правил).
pub fn run_keys(keys: &[String]) -> Vec<AutorunEntry> {
    imp::run_keys(keys)
}

/// Win32-службы из реестра.
pub fn services() -> Vec<ServiceInfo> {
    imp::services()
}
