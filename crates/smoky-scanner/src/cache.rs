//! Кэш чистых файлов между проверками.
//!
//! Файл, который уже проверили той же базой и с теми же настройками и
//! который с тех пор не менялся (тот же размер и время изменения), второй
//! раз не читается. Результат от этого не меняется: проверка
//! детерминирована. Запоминаются только чистые файлы, целиком
//! проверенные: находки и файлы с пропущенным содержимым архива
//! проверяются каждый раз.
//!
//! «Штамп» — отпечаток базы правил и настроек. Сменилась база (обновление
//! YARA Forge, свой `.yar`) или версия smoky — кэш сбрасывается целиком.
//! Запись старше [`MAX_AGE_SECS`] не используется: раз в неделю файл
//! перепроверяется, даже если время изменения подделали.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Сколько секунд запись кэша считается действительной.
pub const MAX_AGE_SECS: i64 = 7 * 24 * 3600;
/// Больше записей не храним: выбрасываем самые старые.
pub const MAX_ENTRIES: usize = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Entry {
    size: u64,
    /// Время изменения, наносекунды от эпохи Unix.
    mtime: i64,
    /// Когда проверен, секунды от эпохи Unix.
    checked: i64,
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    stamp: String,
    entries: HashMap<String, Entry>,
}

#[derive(Debug)]
pub struct ScanCache {
    path: PathBuf,
    stamp: String,
    entries: Mutex<HashMap<String, Entry>>,
    dirty: AtomicBool,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn mtime(meta: &std::fs::Metadata) -> Option<i64> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

/// Пути Windows не различают регистр.
fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

impl ScanCache {
    /// Загрузить кэш; другой штамп или битый файл — пустой кэш.
    pub fn load(path: &Path, stamp: &str) -> Self {
        let stored = crate::store::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Stored>(&b).ok())
            .filter(|s| s.stamp == stamp)
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            stamp: stamp.to_string(),
            entries: Mutex::new(stored.entries),
            dirty: AtomicBool::new(false),
        }
    }

    /// Файл уже проверен этой базой, чист и с тех пор не менялся.
    pub fn is_clean(&self, path: &Path, meta: &std::fs::Metadata) -> bool {
        let Some(m) = mtime(meta) else { return false };
        let Ok(entries) = self.entries.lock() else {
            return false;
        };
        entries.get(&key(path)).is_some_and(|e| {
            e.size == meta.len() && e.mtime == m && now() - e.checked < MAX_AGE_SECS
        })
    }

    /// Запомнить чистый файл. `meta` — снятые до проверки: если файл
    /// поменялся во время проверки, при следующем запуске размер или
    /// время не совпадут.
    pub fn mark_clean(&self, path: &Path, meta: &std::fs::Metadata) {
        let Some(m) = mtime(meta) else { return };
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(
                key(path),
                Entry {
                    size: meta.len(),
                    mtime: m,
                    checked: now(),
                },
            );
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Сколько файлов в кэше.
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |e| e.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Сохранить, выбросив устаревшие записи. Ничего не изменилось —
    /// файл не переписывается.
    pub fn save(&self) -> std::io::Result<()> {
        if !self.dirty.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut entries = self.entries.lock().map(|e| e.clone()).unwrap_or_default();
        let t = now();
        entries.retain(|_, e| t - e.checked < MAX_AGE_SECS);
        if entries.len() > MAX_ENTRIES {
            let mut by_age: Vec<(String, Entry)> = entries.into_iter().collect();
            by_age.sort_by_key(|e| std::cmp::Reverse(e.1.checked));
            by_age.truncate(MAX_ENTRIES);
            entries = by_age.into_iter().collect();
        }
        let data = serde_json::to_vec(&Stored {
            stamp: self.stamp.clone(),
            entries,
        })
        .map_err(std::io::Error::other)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::store::write(&self.path, &data)
    }

    /// Забыть всё (например, по кнопке «полная проверка»).
    pub fn clear(&self) {
        if let Ok(mut e) = self.entries.lock() {
            e.clear();
            self.dirty.store(true, Ordering::Relaxed);
        }
    }
}

/// Штамп кэша: отпечаток базы правил и всего, что влияет на результат
/// проверки чистого файла.
pub fn stamp(db_fingerprint: &str, opts: &crate::ScanOptions) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(smoky_core::rules::DEFAULT_RULES.as_bytes());
    h.update(db_fingerprint.as_bytes());
    h.update([u8::from(opts.heuristics)]);
    match &opts.clam {
        Some(c) => h.update(c.fingerprint.as_bytes()),
        None => h.update(b"no-clam"),
    }
    match &opts.archives {
        Some(a) => h.update(format!("{a:?}").as_bytes()),
        None => h.update(b"no-archives"),
    }
    match &opts.hashdb {
        Some(d) => h.update(d.fingerprint().as_bytes()),
        None => h.update(b"no-hashdb"),
    }
    hex::encode(&h.finalize()[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("smoky-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn remembers_until_file_or_stamp_changes() {
        let d = tmp("basic");
        let f = d.join("a.txt");
        std::fs::write(&f, "hello").unwrap();
        let store = d.join("cache.bin");

        let c = ScanCache::load(&store, "s1");
        let meta = std::fs::metadata(&f).unwrap();
        assert!(!c.is_clean(&f, &meta));
        c.mark_clean(&f, &meta);
        assert!(c.is_clean(&f, &meta));
        c.save().unwrap();

        // Тот же штамп — помнит, регистр пути не важен
        let c = ScanCache::load(&store, "s1");
        let upper = PathBuf::from(f.to_string_lossy().to_uppercase());
        assert!(c.is_clean(&upper, &meta));
        // Другой штамп — пусто
        assert!(ScanCache::load(&store, "s2").is_empty());

        // Файл изменился — проверяем снова
        std::fs::write(&f, "hello, world").unwrap();
        let meta2 = std::fs::metadata(&f).unwrap();
        assert!(!c.is_clean(&f, &meta2));
    }

    #[test]
    fn unchanged_cache_is_not_rewritten_and_garbage_is_empty() {
        let d = tmp("garbage");
        let store = d.join("cache.bin");
        std::fs::write(&store, b"not json at all").unwrap();
        let c = ScanCache::load(&store, "s");
        assert!(c.is_empty());
        c.save().unwrap();
        assert_eq!(std::fs::read(&store).unwrap(), b"not json at all");
    }

    #[test]
    fn stamp_depends_on_db_and_options() {
        let o = crate::ScanOptions::default();
        let off = crate::ScanOptions {
            heuristics: false,
            ..Default::default()
        };
        assert_eq!(stamp("db1", &o), stamp("db1", &o));
        assert_ne!(stamp("db1", &o), stamp("db2", &o));
        assert_ne!(stamp("db1", &o), stamp("db1", &off));
    }
}
