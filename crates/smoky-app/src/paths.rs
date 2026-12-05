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

/// База сигнатур.
pub fn signatures_dir() -> PathBuf {
    data_dir().join("signatures")
}

/// Карантин.
pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

/// Свой файл правил триажа: `rules.toml` в каталоге данных.
pub fn rules_file() -> PathBuf {
    data_dir().join("rules.toml")
}
