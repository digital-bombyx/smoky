//! Контроль целостности: хэши файлов из раздела `[fim]` правил.

use smoky_analysis::fim::{FileState, FimState};
use smoky_core::rules::FimRules;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Подставить переменные окружения вида `%SystemRoot%`. Неизвестные
/// остаются как есть.
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(len) = after.find('%') else { break };
        let name = &after[..len];
        out.push_str(&rest[..start]);
        match crate::system::env_var(name) {
            Some(v) if !name.is_empty() => out.push_str(&v),
            _ => {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
        }
        rest = &after[len + 1..];
    }
    out.push_str(rest);
    out
}

/// Файлы папки по маске `папка\*` или `папка\*.ext`, без рекурсии.
fn folder_files(spec: &str) -> Vec<PathBuf> {
    let spec = expand_env(spec);
    let Some((dir, mask)) = spec.rsplit_once(['\\', '/']) else {
        return Vec::new();
    };
    let ext = mask
        .strip_prefix("*.")
        .map(str::to_lowercase)
        .filter(|e| e != "*");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| match &ext {
            None => true,
            Some(x) => p
                .extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case(x)),
        })
        .collect()
}

/// Все отслеживаемые файлы, которые сейчас существуют.
pub fn targets(rules: &FimRules) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = rules
        .files
        .iter()
        .map(|f| PathBuf::from(expand_env(f)))
        .filter(|p| p.is_file())
        .chain(rules.folders.iter().flat_map(|f| folder_files(f)))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn state_of(path: &Path) -> FileState {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    FileState {
        sha256: crate::files::sha256_file(&path.to_string_lossy()).unwrap_or_default(),
        size,
    }
}

/// Захэшировать отслеживаемые файлы параллельно.
pub fn snapshot(rules: &FimRules) -> FimState {
    let list = targets(rules);
    let threads = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(list.len().max(1));
    let next = Mutex::new(list.iter());
    let files = Mutex::new(std::collections::BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..threads {
            // Замок отпускается внутри and_then, до хэширования
            s.spawn(|| {
                while let Some(path) = next.lock().ok().and_then(|mut it| it.next()) {
                    let st = state_of(path);
                    if let Ok(mut f) = files.lock() {
                        f.insert(path.display().to_string(), st);
                    }
                }
            });
        }
    });
    FimState {
        created: Some(chrono::Local::now()),
        files: files.into_inner().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_expansion() {
        std::env::set_var("SMOKY_FIM_TEST", "X");
        assert_eq!(expand_env(r"%SMOKY_FIM_TEST%\a"), r"X\a");
        assert_eq!(expand_env("%NO_SUCH_VAR_42%/b"), "%NO_SUCH_VAR_42%/b");
        assert_eq!(expand_env("50% off"), "50% off");
    }

    #[test]
    fn hashes_files_and_masks() {
        let d = std::env::temp_dir().join(format!("smoky-fim-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.sys"), b"driver").unwrap();
        std::fs::write(d.join("b.txt"), b"text").unwrap();
        std::fs::write(d.join("hosts"), b"127.0.0.1 x").unwrap();
        let rules = FimRules {
            files: vec![d.join("hosts").display().to_string(), "/no/such".into()],
            folders: vec![format!("{}/*.sys", d.display())],
            accessibility: vec![],
        };
        let s = snapshot(&rules);
        assert_eq!(s.files.len(), 2);
        assert!(s.files.keys().any(|k| k.ends_with("a.sys")));
        assert!(s.files.values().all(|f| f.sha256.len() == 64));
        let all = FimRules {
            folders: vec![format!("{}/*", d.display())],
            ..Default::default()
        };
        assert_eq!(targets(&all).len(), 3);
        let _ = std::fs::remove_dir_all(&d);
    }
}
