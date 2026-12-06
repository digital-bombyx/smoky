//! Настройки smoky: `settings.json` в каталоге данных.
//!
//! Ключи сервисов репутации лежат здесь открытым текстом — это ключи
//! бесплатных API, а файл находится в профиле пользователя.

use serde::{Deserialize, Serialize};
use smoky_scanner::reputation::Keys;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// Ключи MalwareBazaar и VirusTotal.
    #[serde(default)]
    pub reputation: Keys,
    /// Проверять хэши найденного сразу после проверки файлов.
    #[serde(default)]
    pub auto_lookup: bool,
    /// ClamAV как второй движок проверки файлов.
    #[serde(default)]
    pub clamav: ClamSettings,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClamSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Путь к `clamscan.exe` или его папке; пусто — искать самим.
    #[serde(default)]
    pub path: String,
}

pub fn file() -> PathBuf {
    crate::paths::data_dir().join("settings.json")
}

impl Settings {
    /// Прочитать настройки; нет файла или он битый — по умолчанию.
    ///
    /// Битый файл не затирается молча при следующем сохранении: его копия
    /// остаётся рядом как `settings.json.broken`.
    pub fn load_from(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
            Ok(s) => s,
            Err(_) => {
                let _ = std::fs::copy(path, path.with_extension("json.broken"));
                Self::default()
            }
        }
    }

    pub fn load() -> Self {
        Self::load_from(&file())
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self).expect("serializable");
        // Атомарно: оборванная запись не оставит битый файл
        smoky_scanner::store::write_atomic(path, text.as_bytes())
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_defaults() {
        let d = std::env::temp_dir().join(format!("smoky-settings-{}", std::process::id()));
        let p = d.join("settings.json");
        assert!(!Settings::load_from(&p).auto_lookup);
        let s = Settings {
            reputation: Keys {
                malwarebazaar: "mb".into(),
                virustotal: String::new(),
            },
            auto_lookup: true,
            ..Default::default()
        };
        s.save_to(&p).unwrap();
        let back = Settings::load_from(&p);
        assert!(back.auto_lookup);
        assert_eq!(back.reputation.malwarebazaar, "mb");
        std::fs::write(&p, "{ broken").unwrap();
        assert!(!Settings::load_from(&p).auto_lookup);
        assert!(d.join("settings.json.broken").is_file());
        let _ = std::fs::remove_dir_all(&d);
    }
}
