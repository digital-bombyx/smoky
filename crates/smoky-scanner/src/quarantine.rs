//! Карантин: файл переносится в `quarantine\` и хранится в изменённом
//! виде (XOR с ключом), чтобы его нельзя было случайно запустить и чтобы
//! другие антивирусы не реагировали на копию. Рядом — JSON с описанием,
//! по которому файл можно вернуть на место.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
}

pub struct Quarantine {
    dir: PathBuf,
}

fn xor(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
}

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> QuarantineError + '_ {
    move |e| QuarantineError::Io(p.to_path_buf(), e)
}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Поместить файл в карантин и удалить оригинал.
    pub fn put(
        &self,
        path: &Path,
        detections: Vec<String>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        std::fs::create_dir_all(&self.dir).map_err(io(&self.dir))?;
        let mut data = std::fs::read(path).map_err(io(path))?;
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4().simple().to_string(),
            original_path: path.display().to_string(),
            sha256: hex::encode(Sha256::digest(&data)),
            size: data.len() as u64,
            quarantined_at: Local::now(),
            detections,
        };
        xor(&mut data);
        let bin = self.data_path(&entry.id);
        let meta = self.meta_path(&entry.id);
        std::fs::write(&bin, &data).map_err(io(&bin))?;
        let json = serde_json::to_string_pretty(&entry).expect("serializable");
        std::fs::write(&meta, json).map_err(io(&meta))?;
        // Оригинал удаляем последним: если не вышло (файл занят), копия в
        // карантине всё равно уже есть, но запись откатываем
        if let Err(e) = std::fs::remove_file(path) {
            let _ = std::fs::remove_file(&bin);
            let _ = std::fs::remove_file(&meta);
            return Err(QuarantineError::Io(path.to_path_buf(), e));
        }
        Ok(entry)
    }

    /// Записи карантина, новые первыми.
    pub fn list(&self) -> Vec<QuarantineEntry> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out: Vec<QuarantineEntry> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .filter_map(|t| serde_json::from_str(&t).ok())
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
        if target.exists() {
            return Err(QuarantineError::Exists(target));
        }
        let bin = self.data_path(&e.id);
        let mut data = std::fs::read(&bin).map_err(io(&bin))?;
        xor(&mut data);
        if hex::encode(Sha256::digest(&data)) != e.sha256 {
            return Err(QuarantineError::Corrupted(e.id));
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(io(parent))?;
        }
        std::fs::write(&target, &data).map_err(io(&target))?;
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
        for p in [self.data_path(id), self.meta_path(id)] {
            std::fs::remove_file(&p).map_err(io(&p))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_list_restore_delete() {
        let root = std::env::temp_dir().join(format!("smoky-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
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
}
