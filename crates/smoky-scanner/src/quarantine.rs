//! Карантин: файл переносится в `quarantine\` и хранится в изменённом
//! виде (XOR с ключом), чтобы его нельзя было случайно запустить и чтобы
//! другие антивирусы не реагировали на копию. Рядом — JSON с описанием,
//! по которому файл можно вернуть на место.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const KEY: &[u8] = b"smoky-quarantine-0x5m0ky";

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("в карантине нет записи {0}")]
    NotFound(String),
    #[error("{0} уже существует — укажите другой путь")]
    Exists(PathBuf),
    #[error("содержимое {0} повреждено: SHA-256 не совпадает")]
    Corrupted(String),
    /// Файл изменился после проверки (другой SHA-256) или путь ведёт через
    /// ссылку: переносить в карантин и удалять нельзя — это мог быть
    /// подменённый путь к чужому файлу.
    #[error("{0}: file changed since scan or path is a link — not quarantined")]
    Changed(PathBuf),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub quarantined_at: DateTime<Local>,
    /// Сработавшие правила — чтобы было видно, за что файл изолирован.
    pub detections: Vec<String>,
    /// Поток `Zone.Identifier` (Mark-of-the-Web) исходного файла:
    /// возвращается при восстановлении, чтобы SmartScreen и Office
    /// по-прежнему знали, что файл скачан из интернета.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_identifier: Option<String>,
}

pub struct Quarantine {
    dir: PathBuf,
}

/// XOR с ключом; `offset` — позиция куска в файле (для потоковой записи).
fn xor_at(data: &mut [u8], offset: u64) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[((offset + i as u64) % KEY.len() as u64) as usize];
    }
}

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> QuarantineError + '_ {
    move |e| QuarantineError::Io(p.to_path_buf(), e)
}

/// id записи — ровно 32 шестнадцатеричных символа (uuid без дефисов).
/// id приходит из JSON в каталоге карантина и подставляется в путь:
/// `..\..\x` иначе удалял бы чужие файлы.
pub fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Mark-of-the-Web, который ставим восстановленному файлу без своего.
const DEFAULT_ZONE: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

/// Скопировать `src` в `dst` с XOR, посчитав SHA-256 исходных данных.
fn copy_xor(src: &mut dyn Read, dst: &mut dyn Write) -> std::io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut offset = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        xor_at(&mut buf[..n], offset);
        dst.write_all(&buf[..n])?;
        offset += n as u64;
    }
    Ok((hex::encode(h.finalize()), offset))
}

/// Открыть файл для переноса в карантин: не переходя по ссылке в последнем
/// элементе пути, с правом удаления через тот же хэндл.
#[cfg(windows)]
fn open_source(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_DELETE: u32 = 4;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let f = std::fs::OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)?;
    if f.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::other("reparse point"));
    }
    // Каталоги по пути тоже могли подменить junction-ом между проверкой и
    // карантином: настоящий путь открытого файла должен совпасть с заданным
    // Короткие имена 8.3 (`RUNNER~1`) раскрываем: итоговый путь всегда длинный.
    // GetLongPathNameW не идёт по junction-ам, так что подмена каталога
    // по-прежнему даёт расхождение
    let real = final_path(&f)?;
    let asked = long_path(&std::path::absolute(path)?)?;
    if normalize(&real) != normalize(&asked) {
        return Err(std::io::Error::other(format!("path resolves to {real}")));
    }
    Ok(f)
}

#[cfg(windows)]
fn long_path(p: &Path) -> std::io::Result<String> {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let wide = HSTRING::from(p.as_os_str());
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: строка и буфер наши и живы до конца вызова.
        let n = unsafe { GetLongPathNameW(&wide, Some(&mut buf)) } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n]));
        }
        buf.resize(n + 1, 0);
    }
}

#[cfg(windows)]
fn final_path(f: &std::fs::File) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
    let h = HANDLE(f.as_raw_handle());
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: хэндл открыт и жив до конца функции, буфер — наш.
        let n = unsafe { GetFinalPathNameByHandleW(h, &mut buf, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n]));
        }
        buf.resize(n + 1, 0);
    }
}

#[cfg(windows)]
fn normalize(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = p
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .unwrap_or(p);
    p.strip_prefix(r"\\?\")
        .unwrap_or(&p)
        .trim_end_matches('\\')
        .to_lowercase()
}

/// Удалить открытый файл через его же хэндл: удаляется именно то, что
/// прочитали, даже если путь успели подменить.
#[cfg(windows)]
fn delete_by_handle(f: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: хэндл открыт с правом DELETE, структура живёт до конца вызова.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(f.as_raw_handle()),
            FileDispositionInfo,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

#[cfg(not(windows))]
fn open_source(path: &Path) -> std::io::Result<std::fs::File> {
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(std::io::Error::other("symlink"));
    }
    std::fs::File::open(path)
}

#[cfg(not(windows))]
fn delete_by_handle(_f: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn zone_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(":Zone.Identifier");
    PathBuf::from(s)
}

#[cfg(windows)]
fn read_zone(path: &Path) -> Option<String> {
    std::fs::read_to_string(zone_path(path))
        .ok()
        .filter(|z| z.len() < 64 * 1024)
}

#[cfg(not(windows))]
fn read_zone(_path: &Path) -> Option<String> {
    None
}

#[cfg(windows)]
fn write_zone(path: &Path, zone: &str) {
    let _ = std::fs::write(zone_path(path), zone);
}

#[cfg(not(windows))]
fn write_zone(_path: &Path, _zone: &str) {}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn data_path(&self, id: &str) -> PathBuf {
        debug_assert!(is_valid_id(id));
        self.dir.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        debug_assert!(is_valid_id(id));
        self.dir.join(format!("{id}.json"))
    }

    /// Поместить файл в карантин и удалить оригинал.
    pub fn put(
        &self,
        path: &Path,
        detections: Vec<String>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        self.put_checked(path, detections, None)
    }

    /// То же, но с проверкой: содержимое должно совпасть с `expected_sha256`
    /// (хэшем на момент проверки). Иначе между проверкой и карантином файл
    /// подменили, и удалять его нельзя.
    pub fn put_checked(
        &self,
        path: &Path,
        detections: Vec<String>,
        expected_sha256: Option<&str>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        std::fs::create_dir_all(&self.dir).map_err(io(&self.dir))?;
        let mut src = open_source(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::Other {
                QuarantineError::Changed(path.to_path_buf())
            } else {
                QuarantineError::Io(path.to_path_buf(), e)
            }
        })?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let bin = self.data_path(&id);
        let meta = self.meta_path(&id);
        let tmp = self.dir.join(format!("{id}.bin.tmp"));

        // Потоково: файл любого размера не грузится в память целиком
        let copied = (|| {
            let mut out = std::io::BufWriter::new(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)?,
            );
            let r = copy_xor(&mut src, &mut out)?;
            out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok::<_, std::io::Error>(r)
        })();
        let (sha256, size) = match copied {
            Ok(x) => x,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(QuarantineError::Io(path.to_path_buf(), e));
            }
        };
        if expected_sha256.is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case(&sha256)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(QuarantineError::Changed(path.to_path_buf()));
        }
        let entry = QuarantineEntry {
            id,
            original_path: path.display().to_string(),
            sha256,
            size,
            quarantined_at: Local::now(),
            detections,
            zone_identifier: read_zone(path),
        };
        let rollback = || {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(&bin);
            let _ = std::fs::remove_file(&meta);
        };
        if let Err(e) = std::fs::rename(&tmp, &bin) {
            rollback();
            return Err(QuarantineError::Io(bin, e));
        }
        let json = serde_json::to_string_pretty(&entry).expect("serializable");
        if let Err(e) = crate::store::write_atomic(&meta, json.as_bytes()) {
            rollback();
            return Err(QuarantineError::Io(meta, e));
        }
        // Оригинал удаляем последним и через тот же хэндл; не вышло (файл
        // занят) — запись откатываем
        let deleted = if cfg!(windows) {
            delete_by_handle(&src)
        } else {
            drop(src);
            std::fs::remove_file(path)
        };
        if let Err(e) = deleted {
            rollback();
            return Err(QuarantineError::Io(path.to_path_buf(), e));
        }
        Ok(entry)
    }

    /// Записи карантина, новые первыми. Записи с неправильным id (не 32
    /// hex-символа или не совпадает с именем файла) пропускаются.
    pub fn list(&self) -> Vec<QuarantineEntry> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<QuarantineEntry> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .filter_map(|p| {
                let stem = p.file_stem()?.to_str()?.to_string();
                let text = std::fs::read_to_string(&p).ok()?;
                let e: QuarantineEntry = serde_json::from_str(&text).ok()?;
                (is_valid_id(&e.id) && e.id == stem).then_some(e)
            })
            .collect();
        out.sort_by_key(|e| std::cmp::Reverse(e.quarantined_at));
        out
    }

    /// Найти запись по id или его началу (как короткий хэш в git).
    pub fn find(&self, id: &str) -> Result<QuarantineEntry, QuarantineError> {
        let id = id.to_lowercase();
        let found: Vec<_> = self
            .list()
            .into_iter()
            .filter(|e| !id.is_empty() && e.id.starts_with(&id))
            .collect();
        match <[QuarantineEntry; 1]>::try_from(found) {
            Ok([e]) => Ok(e),
            Err(_) => Err(QuarantineError::NotFound(id)),
        }
    }

    /// Вернуть файл: на исходное место или в `to`.
    pub fn restore(&self, id: &str, to: Option<&Path>) -> Result<PathBuf, QuarantineError> {
        let e = self.find(id)?;
        let target = to.map_or_else(|| PathBuf::from(&e.original_path), Path::to_path_buf);
        let bin = self.data_path(&e.id);
        // Сначала проверяем целостность копии, ничего не создавая
        {
            let mut f = std::fs::File::open(&bin).map_err(io(&bin))?;
            let (sha, _) = copy_xor_back(&mut f, &mut std::io::sink()).map_err(io(&bin))?;
            if sha != e.sha256 {
                return Err(QuarantineError::Corrupted(e.id));
            }
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(io(parent))?;
        }
        // create_new: не перезаписываем существующий файл и не идём по
        // заранее подложенной ссылке
        let out = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(QuarantineError::Exists(target))
            }
            Err(err) => return Err(QuarantineError::Io(target, err)),
        };
        let written = (|| {
            let mut f = std::fs::File::open(&bin)?;
            let mut w = std::io::BufWriter::new(out);
            let (sha, _) = copy_xor_back(&mut f, &mut w)?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok::<_, std::io::Error>(sha)
        })();
        match written {
            Ok(sha) if sha == e.sha256 => {}
            Ok(_) => {
                let _ = std::fs::remove_file(&target);
                return Err(QuarantineError::Corrupted(e.id));
            }
            Err(err) => {
                // Частично записанный файл не оставляем: повтор упал бы на Exists
                let _ = std::fs::remove_file(&target);
                return Err(QuarantineError::Io(target, err));
            }
        }
        write_zone(
            &target,
            e.zone_identifier.as_deref().unwrap_or(DEFAULT_ZONE),
        );
        self.remove(&e.id)?;
        Ok(target)
    }

    /// Удалить файл из карантина насовсем.
    pub fn delete(&self, id: &str) -> Result<QuarantineEntry, QuarantineError> {
        let e = self.find(id)?;
        self.remove(&e.id)?;
        Ok(e)
    }

    fn remove(&self, id: &str) -> Result<(), QuarantineError> {
        if !is_valid_id(id) {
            return Err(QuarantineError::NotFound(id.to_string()));
        }
        for p in [self.data_path(id), self.meta_path(id)] {
            std::fs::remove_file(&p).map_err(io(&p))?;
        }
        Ok(())
    }
}

/// Раскодировать копию (XOR симметричен) и посчитать SHA-256 исходника.
fn copy_xor_back(src: &mut dyn Read, dst: &mut dyn Write) -> std::io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut offset = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        xor_at(&mut buf[..n], offset);
        h.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        offset += n as u64;
    }
    Ok((hex::encode(h.finalize()), offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::guard::TempDir;

    #[test]
    fn put_list_restore_delete() {
        let root = std::env::temp_dir().join(format!("smoky-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _guard = TempDir(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let q = Quarantine::new(root.join("quarantine"));

        let f = root.join("evil.exe");
        std::fs::write(&f, b"MZ EVIL-PAYLOAD").unwrap();
        let e = q.put(&f, vec!["Evil_High".into()]).unwrap();
        assert!(!f.exists());
        let stored = std::fs::read(root.join("quarantine").join(format!("{}.bin", e.id))).unwrap();
        assert_ne!(stored, b"MZ EVIL-PAYLOAD");
        assert_eq!(q.list().len(), 1);

        // по короткому префиксу id
        let restored = q.restore(&e.id[..6], None).unwrap();
        assert_eq!(restored, f);
        assert_eq!(std::fs::read(&f).unwrap(), b"MZ EVIL-PAYLOAD");
        assert!(q.list().is_empty());

        let e = q.put(&f, vec![]).unwrap();
        std::fs::write(&f, b"new file").unwrap();
        assert!(matches!(
            q.restore(&e.id, None),
            Err(QuarantineError::Exists(_))
        ));
        q.delete(&e.id).unwrap();
        assert!(q.list().is_empty());
        assert!(matches!(
            q.delete("nope"),
            Err(QuarantineError::NotFound(_))
        ));
    }

    #[test]
    fn traversal_id_in_metadata_is_ignored() {
        let root = std::env::temp_dir().join(format!("smoky-q-trav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _guard = TempDir(root.clone());
        let qdir = root.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();
        let victim = root.join("victim.json");
        std::fs::write(&victim, b"{}").unwrap();
        let bad = serde_json::json!({
            "id": "../victim",
            "original_path": "x",
            "sha256": "",
            "size": 0,
            "quarantined_at": Local::now(),
            "detections": [],
        });
        std::fs::write(qdir.join("evil.json"), bad.to_string()).unwrap();
        let q = Quarantine::new(&qdir);
        assert!(q.list().is_empty());
        assert!(q.delete("../").is_err());
        assert!(victim.exists());
    }

    #[test]
    fn changed_file_is_not_quarantined() {
        let root = std::env::temp_dir().join(format!("smoky-q-chg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _guard = TempDir(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let q = Quarantine::new(root.join("quarantine"));
        let f = root.join("a.exe");
        std::fs::write(&f, b"replaced content").unwrap();
        let r = q.put_checked(&f, vec![], Some(&"0".repeat(64)));
        assert!(matches!(r, Err(QuarantineError::Changed(_))));
        assert!(f.exists());
        assert!(q.list().is_empty());
        // Без лишних файлов в карантине
        let left: Vec<_> = std::fs::read_dir(root.join("quarantine"))
            .unwrap()
            .collect();
        assert!(left.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_not_quarantined() {
        let root = std::env::temp_dir().join(format!("smoky-q-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _guard = TempDir(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("real.txt");
        std::fs::write(&target, b"data").unwrap();
        let link = root.join("link.exe");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let q = Quarantine::new(root.join("quarantine"));
        assert!(matches!(
            q.put(&link, vec![]),
            Err(QuarantineError::Changed(_))
        ));
        assert!(target.exists());
    }
}
