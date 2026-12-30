//! Малоизвестные точки автозапуска: DLL, которые загружают сама Windows и
//! её службы (LSA, печать, netsh, AppInit), профилировщики .NET, Active
//! Setup, BootExecute, сценарий входа, заставка. Идея списка — из OpenEDR,
//! реализация своя. Что подозрительно, решает `smoky-analysis`.

use smoky_core::snapshot::AutostartPoint;

/// Все заданные точки, вместе со стандартными.
pub fn collect() -> Vec<AutostartPoint> {
    imp::collect()
}

#[cfg(windows)]
mod imp {
    use crate::persistence::{expand_env, open_key};
    use smoky_core::hidden;
    use smoky_core::snapshot::{AutostartKind as Kind, AutostartPoint};
    use winreg::enums::{RegType, KEY_READ};
    use winreg::types::FromRegValue;
    use winreg::RegKey;

    /// Строки значения: у REG_MULTI_SZ — все непустые, иначе одна.
    fn texts(k: &RegKey, name: &str) -> Vec<String> {
        let Ok(v) = k.get_raw_value(name) else {
            return Vec::new();
        };
        let all = match v.vtype {
            RegType::REG_MULTI_SZ => Vec::<String>::from_reg_value(&v).unwrap_or_default(),
            RegType::REG_DWORD => u32::from_reg_value(&v)
                .map(|n| vec![n.to_string()])
                .unwrap_or_default(),
            _ => String::from_reg_value(&v)
                .map(|s| vec![s])
                .unwrap_or_default(),
        };
        all.into_iter()
            // LSA хранит пустой список как строку из двух кавычек
            .filter(|s| !s.trim().trim_matches('"').is_empty())
            .collect()
    }

    fn text(k: &RegKey, name: &str) -> String {
        texts(k, name).into_iter().next().unwrap_or_default()
    }

    struct Points(Vec<AutostartPoint>);

    impl Points {
        fn push(&mut self, kind: Kind, key: &str, name: &str, value: &str) {
            let value = expand_env(value.trim());
            if !value.is_empty() {
                self.0.push(AutostartPoint {
                    kind,
                    key: key.to_string(),
                    name: name.to_string(),
                    value,
                });
            }
        }

        /// Значения одного ключа.
        fn values(&mut self, kind: Kind, key: &str, names: &[String]) {
            let Some(k) = open_key(key) else { return };
            for name in names {
                for value in texts(&k, name) {
                    self.push(kind, key, name, &value);
                }
            }
        }

        /// Все значения ключа.
        fn every_value(&mut self, kind: Kind, key: &str) {
            let Some(k) = open_key(key) else { return };
            let names: Vec<String> = k.enum_values().flatten().map(|(n, _)| n).collect();
            self.values(kind, key, &names);
        }

        /// Одно значение в каждом подключе.
        fn subkeys(&mut self, kind: Kind, key: &str, value: &str) {
            let Some(k) = open_key(key) else { return };
            for sub in k.enum_keys().flatten() {
                if let Ok(s) = k.open_subkey_with_flags(&sub, KEY_READ) {
                    self.push(kind, key, &sub, &text(&s, value));
                }
            }
        }
    }

    pub fn collect() -> Vec<AutostartPoint> {
        let mut p = Points(Vec::new());
        app_init(&mut p);
        let control = r"HKLM\SYSTEM\CurrentControlSet\Control";
        let session = format!(r"{control}\Session Manager");
        p.every_value(
            Kind::AppCert,
            &format!(r"{session}\{}", hidden!("AppCertDlls")),
        );
        let lsa = format!(r"{control}\Lsa");
        let packages = hidden!("Security Packages");
        p.values(
            Kind::Lsa,
            &lsa,
            &[
                hidden!("Authentication Packages"),
                hidden!("Notification Packages"),
                packages.clone(),
            ],
        );
        p.values(Kind::Lsa, &format!(r"{lsa}\OSConfig"), &[packages]);
        // Одна строка: «credssp.dll, other.dll»
        let providers = format!(r"{control}\SecurityProviders");
        if let Some(k) = open_key(&providers) {
            for dll in text(&k, "SecurityProviders").split(',') {
                p.push(Kind::SecurityProvider, &providers, "SecurityProviders", dll);
            }
        }
        p.subkeys(
            Kind::PrintMonitor,
            &format!(r"{control}\Print\Monitors"),
            "Driver",
        );
        p.subkeys(
            Kind::PrintProvider,
            &format!(r"{control}\Print\Providers"),
            "Name",
        );
        for soft in [r"HKLM\SOFTWARE", r"HKLM\SOFTWARE\WOW6432Node"] {
            p.every_value(Kind::Netsh, &format!(r"{soft}\Microsoft\NetSh"));
            p.subkeys(
                Kind::ActiveSetup,
                &format!(r"{soft}\Microsoft\Active Setup\Installed Components"),
                &hidden!("StubPath"),
            );
        }
        p.values(
            Kind::BootExecute,
            &session,
            &[
                hidden!("BootExecute"),
                hidden!("SetupExecute"),
                "Execute".into(),
            ],
        );
        p.subkeys(
            Kind::TimeProvider,
            r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders",
            "DllName",
        );
        network_providers(&mut p, control);
        service_dlls(&mut p);
        environment(&mut p, &session);
        p.values(
            Kind::Screensaver,
            r"HKCU\Control Panel\Desktop",
            &[hidden!("SCRNSAVE.EXE")],
        );
        p.0
    }

    /// AppInit_DLLs действует, только если включён LoadAppInit_DLLs.
    fn app_init(p: &mut Points) {
        for key in [
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        ] {
            let Some(k) = open_key(key) else { continue };
            if text(&k, &hidden!("LoadAppInit_DLLs")).trim() != "1" {
                continue;
            }
            let name = hidden!("AppInit_DLLs");
            // Разделители — пробел и запятая, поэтому пути здесь короткие
            for dll in text(&k, &name).split([' ', ',']) {
                p.push(Kind::AppInit, key, &name, dll);
            }
        }
    }

    /// Сетевые провайдеры: их DLL получает пароль при входе в Windows.
    fn network_providers(p: &mut Points, control: &str) {
        let Some(order) = open_key(&format!(r"{control}\NetworkProvider\Order")) else {
            return;
        };
        for name in text(&order, "ProviderOrder").split(',') {
            let name = name.trim();
            let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}\NetworkProvider");
            if let Some(k) = open_key(&key).filter(|_| !name.is_empty()) {
                p.push(Kind::NetworkProvider, &key, name, &text(&k, "ProviderPath"));
            }
        }
    }

    /// DLL служб, которые работают внутри svchost.exe.
    fn service_dlls(p: &mut Points) {
        let root = r"HKLM\SYSTEM\CurrentControlSet\Services";
        let Some(services) = open_key(root) else {
            return;
        };
        for name in services.enum_keys().flatten() {
            let Ok(k) = services.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            // Только службы; 0x80 — экземпляр пользовательской службы, копия
            // шаблона с именем, которое меняется при каждом входе
            let ty: u32 = k.get_value("Type").unwrap_or(0);
            if ty & 0x30 == 0 || ty & 0x80 != 0 {
                continue;
            }
            let mut dll = k
                .open_subkey_with_flags("Parameters", KEY_READ)
                .map(|s| text(&s, "ServiceDll"))
                .unwrap_or_default();
            if dll.is_empty() {
                dll = text(&k, "ServiceDll");
            }
            p.push(Kind::ServiceDll, root, &name, &dll);
        }
    }

    /// Переменные среды компьютера и пользователя: сценарий входа,
    /// профилировщики и перехватчики запуска .NET.
    fn environment(p: &mut Points, session: &str) {
        let keys = [
            r"HKCU\Environment".to_string(),
            format!(r"{session}\Environment"),
        ];
        let scopes: Vec<(&String, RegKey)> = keys
            .iter()
            .filter_map(|key| Some((key, open_key(key)?)))
            .collect();
        let logon = hidden!("UserInitMprLogonScript");
        let hooks = hidden!("DOTNET_STARTUP_HOOKS");
        for (key, k) in &scopes {
            p.push(Kind::LogonScript, key, &logon, &text(k, &logon));
            for dll in text(k, &hooks).split(';') {
                p.push(Kind::StartupHook, key, &hooks, dll);
            }
        }
        for prefix in ["COR", "CORECLR"] {
            // Включить профилировщик и задать путь можно в разных ключах
            let enabled = scopes
                .iter()
                .any(|(_, k)| text(k, &format!("{prefix}_ENABLE_PROFILING")).trim() == "1");
            if !enabled {
                continue;
            }
            let before = p.0.len();
            for (key, k) in &scopes {
                for suffix in ["", "_32", "_64"] {
                    let name = format!("{prefix}_PROFILER_PATH{suffix}");
                    p.push(Kind::Profiler, key, &name, &text(k, &name));
                }
            }
            // Пути нет — .NET ищет DLL по CLSID
            if p.0.len() == before {
                for (key, k) in &scopes {
                    let name = format!("{prefix}_PROFILER");
                    p.push(Kind::Profiler, key, &name, &text(k, &name));
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn collect() -> Vec<super::AutostartPoint> {
        Vec::new()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use smoky_core::snapshot::AutostartKind as Kind;

    #[test]
    fn standard_points_are_read() {
        let points = super::collect();
        let has = |kind, part: &str| {
            points
                .iter()
                .any(|p| p.kind == kind && p.value.to_lowercase().contains(part))
        };
        // Есть в любой Windows
        assert!(has(Kind::BootExecute, "autochk"), "{points:#?}");
        assert!(has(Kind::ServiceDll, r"\system32\"));
        assert!(has(Kind::Netsh, ".dll"));
        assert!(points.iter().all(|p| !p.value.trim().is_empty()));
    }
}
