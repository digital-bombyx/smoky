//! Где smoky хранит данные.
//!
//! Портативная версия (рядом с exe лежит файл `portable`) держит всё рядом
//! с собой — её можно носить на флешке. Иначе данные в
//! `%LOCALAPPDATA%\smoky` (на других ОС — `$XDG_DATA_HOME/smoky` или
//! `~/.local/share/smoky`): установленная программа не может писать в
//! Program Files.
//!
//! Переменная окружения `SMOKY_DATA_DIR` переопределяет оба варианта.

use std::path::{Path, PathBuf};

/// Каталог exe.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Портативный режим: рядом с exe есть файл `portable`.
pub fn is_portable() -> bool {
    exe_dir().join("portable").is_file()
}

fn user_data_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        env("LOCALAPPDATA")
    } else {
        env("XDG_DATA_HOME").or_else(|| env("HOME").map(|h| h.join(".local").join("share")))
    }
}

/// Корневой каталог данных.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("SMOKY_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    if is_portable() {
        return exe_dir();
    }
    user_data_dir()
        .map(|d| d.join("smoky"))
        .unwrap_or_else(exe_dir)
}

/// Отчёты и `baseline.json`.
pub fn scans_dir() -> PathBuf {
    data_dir().join("scans")
}

/// Кэш чистых файлов между проверками.
pub fn scan_cache_file() -> PathBuf {
    data_dir().join("cache").join("scan-cache.bin")
}

/// Индикаторы abuse.ch (ThreatFox, Feodo Tracker).
pub fn ioc_dir() -> PathBuf {
    data_dir().join("ioc")
}

/// Правила Sigma (пакет Core SigmaHQ): `rules\windows\…` и `version.json`.
pub fn sigma_dir() -> PathBuf {
    data_dir().join("sigma")
}

/// База сигнатур.
pub fn signatures_dir() -> PathBuf {
    data_dir().join("signatures")
}

/// Карантин.
pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

/// ClamAV из комплекта: программы — в `clamav\` рядом с exe (в Program
/// Files их подменит только администратор), база и конфиги — в
/// `clamav\` каталога данных. `SMOKY_CLAMAV_DIR` указывает папку с
/// программами (для сборки разработчика).
///
/// Процесс с правами администратора эту переменную не смотрит (её может
/// задать любая программа пользователя), а конфиги установленной копии
/// держит в `state\`: подменённый `clamd.conf` управлял бы `clamd` с
/// правами.
pub fn clamav() -> smoky_scanner::clamd::ClamPaths {
    clamav_paths(elevated(), exe_dir_protected())
}

fn clamav_paths(elevated: bool, protected: bool) -> smoky_scanner::clamd::ClamPaths {
    let engine = std::env::var_os("SMOKY_CLAMAV_DIR")
        .filter(|v| !v.is_empty() && !elevated)
        .map(PathBuf::from)
        .unwrap_or_else(|| exe_dir().join("clamav"));
    let data = data_dir().join("clamav");
    smoky_scanner::clamd::ClamPaths {
        engine,
        db: data.join("db"),
        work: if elevated && protected {
            exe_dir().join("state").join("clamav")
        } else {
            data
        },
    }
}

/// Свой файл правил триажа: `rules.toml` в каталоге данных.
///
/// Процесс с правами администратора берёт правила только рядом с exe в
/// Program Files (туда пишет только администратор) — `rules.toml` из
/// каталога пользователя мог бы подложить вредонос, добавив себя в
/// исключения. Без такого файла — встроенные правила.
pub fn rules_file() -> PathBuf {
    if elevated() {
        return exe_dir().join("rules.toml");
    }
    data_dir().join("rules.toml")
}

/// Процесс работает с правами администратора.
pub fn elevated() -> bool {
    smoky_collectors::system::is_admin()
}

/// exe лежит в Program Files: писать туда может только администратор,
/// значит, ни exe, ни DLL рядом, ни файлы в `state\` процесс без прав не
/// подменит. Портативная копия и установка «для текущего пользователя»
/// этого не дают. Где Program Files, говорит Windows, а не переменные
/// окружения: их пользователь может переопределить.
pub fn exe_dir_protected() -> bool {
    if !cfg!(windows) || is_portable() {
        return false;
    }
    let dir = exe_dir().display().to_string();
    smoky_scanner::store::guard::program_files()
        .iter()
        .any(|pf| smoky_analysis::winpath::is_under(&dir, &pf.display().to_string()))
}

/// Где триаж хранит своё состояние (`baseline.json`, `fim.json`).
///
/// С правами администратора и exe в Program Files — `state\` рядом с exe:
/// иначе вредонос без прав переписал бы прошлый снимок и спрятал свои
/// изменения от сравнения. В остальных случаях — `scans\` в каталоге
/// данных, как раньше.
pub fn state_dir() -> PathBuf {
    if elevated() && exe_dir_protected() {
        exe_dir().join("state")
    } else {
        scans_dir()
    }
}

/// Состояние триажа защищено от процессов без прав (см. [`state_dir`]).
pub fn state_trusted() -> bool {
    elevated() && exe_dir_protected()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_clamav_configs_are_protected() {
        let p = clamav_paths(true, true);
        assert_eq!(p.engine, exe_dir().join("clamav"));
        assert_eq!(p.work, exe_dir().join("state").join("clamav"));
        // База остаётся общей с окном без прав
        assert_eq!(p.db, data_dir().join("clamav").join("db"));
        assert_eq!(clamav_paths(false, true).work, data_dir().join("clamav"));
    }
}
