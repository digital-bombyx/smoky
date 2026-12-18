//! Офлайн-список SHA-256 известных вредоносных образцов (полная выгрузка
//! MalwareBazaar): файл из отсортированных 32-байтовых записей. Поиск —
//! двоичный, чтением отдельных записей, без загрузки файла в память.
//! Во время проверки ничего не отправляется.

use std::fs::File;
use std::path::Path;

/// Имя файла в каталоге индикаторов.
pub const FILE: &str = "malwarebazaar.bin";
const RECORD: u64 = 32;

/// Открытый список хэшей.
#[derive(Debug)]
pub struct HashDb {
    file: File,
    count: u64,
    /// Размер и время изменения: для кэша чистых файлов.
    fingerprint: String,
}

impl HashDb {
    /// Открыть список; нет файла или он испорчен — `None`.
    pub fn open(path: &Path) -> Option<Self> {
        let file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        let len = meta.len();
        if len == 0 || len % RECORD != 0 {
            return None;
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        Some(Self {
            file,
            count: len / RECORD,
            fingerprint: format!("{len}-{modified}"),
        })
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Есть ли SHA-256 (hex, любой регистр) в списке.
    pub fn contains(&self, sha256: &str) -> bool {
        parse_hex(sha256.trim()).is_some_and(|h| self.contains_raw(&h))
    }

    pub fn contains_raw(&self, h: &[u8; 32]) -> bool {
        let (mut lo, mut hi) = (0u64, self.count);
        let mut rec = [0u8; 32];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if !read_at(&self.file, &mut rec, mid * RECORD) {
                return false;
            }
            match rec.cmp(h) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }
}

#[cfg(windows)]
fn read_at(f: &File, buf: &mut [u8], offset: u64) -> bool {
    use std::os::windows::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        match f.seek_read(&mut buf[done..], offset + done as u64) {
            Ok(0) | Err(_) => return false,
            Ok(n) => done += n,
        }
    }
    true
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], offset: u64) -> bool {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, offset).is_ok()
}

/// 64 шестнадцатеричных символа → 32 байта.
pub fn parse_hex(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = nib(pair[0])? << 4 | nib(pair[1])?;
    }
    Some(out)
}

/// Хэши из текста выгрузки: по одному в строке, строки с `#` — комментарии.
/// Результат отсортирован и без повторов — готов к записи.
pub fn parse_list(text: &str) -> Vec<[u8; 32]> {
    let mut v: Vec<[u8; 32]> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(parse_hex)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Содержимое файла списка из отсортированных хэшей.
pub fn encode(sorted: &[[u8; 32]]) -> Vec<u8> {
    sorted.concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_write_and_search() {
        let a = "aa".repeat(32);
        let b = "0F".repeat(32);
        let c = "33".repeat(32);
        let text = format!("# MalwareBazaar dump\n{a}\n\n{b}\nnot a hash\n{c}\n{a}\n");
        let list = parse_list(&text);
        assert_eq!(list.len(), 3);
        let path = std::env::temp_dir().join(format!("smoky-hashdb-{}.bin", std::process::id()));
        std::fs::write(&path, encode(&list)).unwrap();
        let db = HashDb::open(&path).unwrap();
        assert_eq!(db.len(), 3);
        assert!(db.contains(&a));
        assert!(db.contains(&b.to_lowercase()));
        assert!(db.contains(&c.to_uppercase()));
        assert!(!db.contains(&"11".repeat(32)));
        assert!(!db.contains(&"ff".repeat(32)));
        assert!(!db.contains("xyz"));
        drop(db);
        std::fs::write(&path, b"broken").unwrap();
        assert!(HashDb::open(&path).is_none());
        let _ = std::fs::remove_file(&path);
    }
}
