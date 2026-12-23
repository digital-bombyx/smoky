//! Следы на диске: Prefetch и именованные каналы
//! (аналоги `Get-IRPrefetchData` и `Get-IRSuspiciousPipes`).

use chrono::{DateTime, Local};
use regex::Regex;
use smoky_core::snapshot::PrefetchEntry;
use std::path::Path;
use std::sync::LazyLock;

static PF_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.+?)-[A-F0-9]{8}\.pf$").unwrap());

/// Имя exe из имени файла Prefetch: `CMD.EXE-0BD30981.pf` → `CMD.EXE`.
pub fn prefetch_exe_name(file_name: &str) -> Option<String> {
    PF_NAME.captures(file_name).map(|c| c[1].to_string())
}

/// 50 самых свежих файлов Prefetch (нужны права администратора).
pub fn prefetch(system_root: &str) -> Vec<PrefetchEntry> {
    let dir = Path::new(system_root).join("Prefetch");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PrefetchEntry> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let exe_name = prefetch_exe_name(&name)?;
            let meta = e.metadata().ok()?;
            Some(PrefetchEntry {
                name,
                exe_name,
                last_write: DateTime::<Local>::from(meta.modified().ok()?),
                size_bytes: meta.len(),
            })
        })
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.last_write));
    out.truncate(50);
    out
}

/// Имена всех именованных каналов. `None` — список прочитать не удалось.
#[cfg(windows)]
pub fn pipes() -> Option<Vec<String>> {
    match std::fs::read_dir(r"\\.\pipe\") {
        Ok(entries) => Some(
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect(),
        ),
        Err(_) => None,
    }
}

#[cfg(not(windows))]
pub fn pipes() -> Option<Vec<String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_name() {
        assert_eq!(
            prefetch_exe_name("CMD.EXE-0BD30981.pf").as_deref(),
            Some("CMD.EXE")
        );
        assert_eq!(
            prefetch_exe_name("MY-APP.EXE-1A2B3C4D.pf").as_deref(),
            Some("MY-APP.EXE")
        );
        assert_eq!(prefetch_exe_name("Layout.ini"), None);
    }
}
