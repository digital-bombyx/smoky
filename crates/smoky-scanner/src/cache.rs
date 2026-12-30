//! Кэш чистых файлов между проверками.
//!
//! Файл, который уже проверили той же базой и с теми же настройками и
//! который с тех пор не менялся (тот же размер, время изменения и время
//! изменения записи NTFS), второй раз не читается. Результат от этого не меняется: проверка
//! детерминирована. Запоминаются только чистые файлы, целиком
//! проверенные: находки и файлы с пропущенным содержимым архива
//! проверяются каждый раз.
//!
//! «Штамп» — отпечаток базы правил и настроек. Сменилась база (обновление
//! YARA Forge, свой `.yar`) или версия smoky — кэш сбрасывается целиком.
//! Время изменения (mtime) программа может вернуть назад после записи в
//! файл (timestomping). Время изменения записи NTFS (ChangeTime) обычным
//! API не выставить, поэтому оно тоже входит в отпечаток. Запись старше
//! [`MAX_AGE_SECS`] не используется: раз в неделю файл перепроверяется в
//! любом случае.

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
    /// ChangeTime NTFS (FILETIME). У записей старых версий — 0: такие
    /// файлы один раз перепроверяются.
    #[serde(default)]
    ctime: i64,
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

/// Запись ещё действительна. Дата из будущего — нет: с ней файл не
/// перепроверялся бы никогда.
fn fresh(checked: i64, now: i64) -> bool {
    (0..MAX_AGE_SECS).contains(&now.saturating_sub(checked))
}

fn mtime(meta: &std::fs::Metadata) -> Option<i64> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(d.as_nanos()).ok()
}

/// ChangeTime NTFS: меняется при любой записи в файл и при смене его
/// атрибутов, и его не выставить через `SetFileTime`. `None` — файл не
/// открыть или другая ОС.
#[cfg(windows)]
pub(crate) fn change_time(path: &Path) -> Option<i64> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    };
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_ALL: u32 = 0x7;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let mut info = FILE_BASIC_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileBasicInfo,
            (&mut info as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
        .ok()?;
    }
    Some(info.ChangeTime)
}

#[cfg(not(windows))]
pub(crate) fn change_time(_path: &Path) -> Option<i64> {
    None
}

/// Отпечаток файла для кэша, снятый до проверки: если файл поменяется во
/// время проверки, при следующем запуске отпечаток не совпадёт.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileState {
    size: u64,
    mtime: i64,
    ctime: i64,
}

impl FileState {
    /// `None` — у файла нет времени изменения (такой не кэшируем).
    pub fn of(path: &Path, meta: &std::fs::Metadata) -> Option<Self> {
        Some(Self {
            size: meta.len(),
            mtime: mtime(meta)?,
            ctime: change_time(path).unwrap_or(0),
        })
    }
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
    pub fn is_clean(&self, path: &Path, state: &FileState) -> bool {
        let Ok(entries) = self.entries.lock() else {
            return false;
        };
        entries.get(&key(path)).is_some_and(|e| {
            e.size == state.size
                && e.mtime == state.mtime
                && e.ctime == state.ctime
                && fresh(e.checked, now())
        })
    }

    /// Запомнить чистый файл. `state` — снятый до проверки.
    pub fn mark_clean(&self, path: &Path, state: &FileState) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(
                key(path),
                Entry {
                    size: state.size,
                    mtime: state.mtime,
                    ctime: state.ctime,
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
        entries.retain(|_, e| fresh(e.checked, t));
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
    // Свежие списки abuse.ch — повод проверить чистые файлы снова
    if let Some(i) = &opts.iocs {
        h.update(format!("{:?}", i.updated).as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::guard::TempDir;

    fn tmp(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("smoky-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }

    #[test]
    fn remembers_until_file_or_stamp_changes() {
        let guard = tmp("basic");
        let d = guard.0.clone();
        let f = d.join("a.txt");
        std::fs::write(&f, "hello").unwrap();
        let store = d.join("cache.bin");

        let c = ScanCache::load(&store, "s1");
        let state = |p: &Path| FileState::of(p, &std::fs::metadata(p).unwrap()).unwrap();
        let st = state(&f);
        assert!(!c.is_clean(&f, &st));
        c.mark_clean(&f, &st);
        assert!(c.is_clean(&f, &st));
        c.save().unwrap();

        // Тот же штамп — помнит, регистр пути не важен
        let c = ScanCache::load(&store, "s1");
        let upper = PathBuf::from(f.to_string_lossy().to_uppercase());
        assert!(c.is_clean(&upper, &st));
        // Другой штамп — пусто
        assert!(ScanCache::load(&store, "s2").is_empty());

        // Файл изменился — проверяем снова
        std::fs::write(&f, "hello, world").unwrap();
        assert!(!c.is_clean(&f, &state(&f)));
    }

    /// Запись в файл с возвратом размера и времени изменения (timestomping)
    /// всё равно сбрасывает кэш: ChangeTime так не вернуть.
    #[cfg(windows)]
    #[test]
    fn timestomped_file_is_rescanned() {
        let guard = tmp("stomp");
        let d = guard.0.clone();
        let f = d.join("a.bin");
        std::fs::write(&f, "AAAA").unwrap();
        let store = d.join("cache.bin");
        let c = ScanCache::load(&store, "s");
        let before = std::fs::metadata(&f).unwrap();
        let st = FileState::of(&f, &before).unwrap();
        c.mark_clean(&f, &st);
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(&f, "BBBB").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(before.modified().unwrap())
            .unwrap();
        let after = std::fs::metadata(&f).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        assert!(!c.is_clean(&f, &FileState::of(&f, &after).unwrap()));
    }

    #[test]
    fn old_and_future_entries_expire() {
        let t = 1_800_000_000;
        assert!(fresh(t, t));
        assert!(fresh(t - MAX_AGE_SECS + 1, t));
        assert!(!fresh(t - MAX_AGE_SECS, t));
        assert!(!fresh(t + 1, t));
        assert!(!fresh(i64::MAX, t));
        assert!(!fresh(i64::MIN, t));
    }

    #[test]
    fn unchanged_cache_is_not_rewritten_and_garbage_is_empty() {
        let guard = tmp("garbage");
        let d = guard.0.clone();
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
