//! Проверка содержимого ZIP-архивов (и форматов на нём: .docx, .jar…)
//! в памяти, без распаковки на диск.
//!
//! Бюджеты защищают от zip-бомб и вложенных архивов: глубина, число
//! записей, размер записи и общий объём распакованного. Заявленным в
//! архиве размерам не верим — читаем не больше предела. Всё, что не
//! проверено (шифрование, неизвестный метод сжатия, превышен бюджет),
//! попадает в отчёт как «пропущено», а не молча считается чистым.

use std::io::{Cursor, Read, Seek};

/// Пределы проверки одного архива (вместе со вложенными).
#[derive(Debug, Clone)]
pub struct ArchiveLimits {
    /// Глубина вложенности: архив в архиве в архиве…
    pub max_depth: usize,
    /// Записей всего, со вложенными.
    pub max_entries: usize,
    /// Распакованный размер одной записи.
    pub max_entry_size: u64,
    /// Распакованный объём всего архива.
    pub max_total: u64,
    /// Степень сжатия, выше которой большая запись считается бомбой.
    pub max_ratio: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 10_000,
            max_entry_size: 100 * 1024 * 1024,
            max_total: 1024 * 1024 * 1024,
            max_ratio: 200,
        }
    }
}

/// Записи меньше этого не проверяем на степень сжатия: маленькие файлы
/// из нулей сжимаются в сотни раз совершенно законно.
const RATIO_MIN_SIZE: u64 = 1024 * 1024;

pub const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";

/// Запись архива, которую нужно проверить: путь внутри архива
/// (вложенные через `!`), содержимое.
pub struct Entry {
    pub name: String,
    pub data: Vec<u8>,
}

/// Что не удалось проверить.
pub struct Skip {
    pub name: String,
    pub reason: String,
}

#[derive(Default)]
struct Budget {
    entries: usize,
    total: u64,
    exhausted: Option<String>,
}

/// Обойти архив и отдать каждую запись в `visit`. Вложенные ZIP
/// раскрываются до `max_depth`.
pub fn walk<R: Read + Seek>(
    reader: R,
    limits: &ArchiveLimits,
    visit: &mut dyn FnMut(&Entry),
) -> Result<Vec<Skip>, String> {
    let mut skips = Vec::new();
    let mut budget = Budget::default();
    walk_inner(reader, "", 1, limits, &mut budget, visit, &mut skips)?;
    if let Some(reason) = budget.exhausted {
        skips.push(Skip {
            name: String::new(),
            reason,
        });
    }
    Ok(skips)
}

fn walk_inner<R: Read + Seek>(
    reader: R,
    prefix: &str,
    depth: usize,
    limits: &ArchiveLimits,
    budget: &mut Budget,
    visit: &mut dyn FnMut(&Entry),
    skips: &mut Vec<Skip>,
) -> Result<(), String> {
    let mut zip = zip::ZipArchive::new(reader).map_err(|e| e.to_string())?;
    for i in 0..zip.len() {
        if budget.exhausted.is_some() {
            return Ok(());
        }
        let mut f = match zip.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                skips.push(Skip {
                    name: format!("{prefix}#{i}"),
                    reason: e.to_string(),
                });
                continue;
            }
        };
        if f.is_dir() {
            continue;
        }
        let name = format!(
            "{prefix}{}",
            f.name()
                .map(|n| n.into_owned())
                .unwrap_or_else(|_| format!("#{i}"))
        );
        budget.entries += 1;
        if budget.entries > limits.max_entries {
            budget.exhausted = Some(format!(
                "more than {} entries, the rest is not checked",
                limits.max_entries
            ));
            return Ok(());
        }
        if f.encrypted() {
            skips.push(Skip {
                name,
                reason: "encrypted entry".into(),
            });
            continue;
        }
        let declared = f.size();
        let packed = f.compressed_size().max(1);
        if declared > limits.max_entry_size {
            skips.push(Skip {
                name,
                reason: format!(
                    "unpacked size over {} MB",
                    limits.max_entry_size / (1024 * 1024)
                ),
            });
            continue;
        }
        if declared >= RATIO_MIN_SIZE && declared / packed > limits.max_ratio {
            skips.push(Skip {
                name,
                reason: format!(
                    "compression ratio {}:1 — possible zip bomb",
                    declared / packed
                ),
            });
            continue;
        }
        let left = limits.max_total.saturating_sub(budget.total);
        let cap = limits.max_entry_size.min(left);
        let mut data = Vec::new();
        if let Err(e) = (&mut f).take(cap + 1).read_to_end(&mut data) {
            skips.push(Skip {
                name,
                reason: e.to_string(),
            });
            continue;
        }
        let read = data.len() as u64;
        if read > cap {
            if cap < limits.max_entry_size {
                budget.exhausted = Some(format!(
                    "unpacked data over {} MB, the rest is not checked",
                    limits.max_total / (1024 * 1024)
                ));
                return Ok(());
            }
            skips.push(Skip {
                name,
                reason: "real unpacked size is larger than declared".into(),
            });
            continue;
        }
        budget.total += read;
        drop(f);

        let entry = Entry {
            name: name.clone(),
            data,
        };
        visit(&entry);
        if entry.data.starts_with(ZIP_MAGIC) {
            if depth >= limits.max_depth {
                skips.push(Skip {
                    name,
                    reason: format!("nested archive deeper than {}", limits.max_depth),
                });
                continue;
            }
            if let Err(e) = walk_inner(
                Cursor::new(entry.data),
                &format!("{name}!"),
                depth + 1,
                limits,
                budget,
                visit,
                skips,
            ) {
                skips.push(Skip {
                    name,
                    reason: format!("nested archive: {e}"),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    pub(crate) fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn collect(zip: Vec<u8>, limits: &ArchiveLimits) -> (Vec<String>, Vec<Skip>) {
        let mut names = Vec::new();
        let skips = walk(Cursor::new(zip), limits, &mut |e| {
            names.push(e.name.clone())
        })
        .unwrap();
        (names, skips)
    }

    #[test]
    fn walks_nested_archives() {
        let inner = make_zip(&[("payload.exe", b"EVIL")]);
        let outer = make_zip(&[("readme.txt", b"hi"), ("inner.zip", &inner)]);
        let (names, skips) = collect(outer, &ArchiveLimits::default());
        assert_eq!(names, ["readme.txt", "inner.zip", "inner.zip!payload.exe"]);
        assert!(skips.is_empty());
    }

    #[test]
    fn depth_limit() {
        let l3 = make_zip(&[("deep.txt", b"x")]);
        let l2 = make_zip(&[("l3.zip", &l3)]);
        let l1 = make_zip(&[("l2.zip", &l2)]);
        let limits = ArchiveLimits {
            max_depth: 2,
            ..Default::default()
        };
        let (names, skips) = collect(l1, &limits);
        assert_eq!(names, ["l2.zip", "l2.zip!l3.zip"]);
        assert!(skips[0].reason.contains("deeper"));
    }

    #[test]
    fn zip_bomb_is_skipped() {
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let bomb = make_zip(&[("zeros.bin", &zeros), ("ok.txt", b"fine")]);
        let (names, skips) = collect(bomb, &ArchiveLimits::default());
        assert_eq!(names, ["ok.txt"]);
        assert!(skips[0].reason.contains("zip bomb"));
    }

    #[test]
    fn entry_and_total_budgets() {
        let zip = make_zip(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let limits = ArchiveLimits {
            max_entries: 2,
            ..Default::default()
        };
        let (names, skips) = collect(zip.clone(), &limits);
        assert_eq!(names.len(), 2);
        assert!(skips.last().unwrap().reason.contains("entries"));

        let big = make_zip(&[("a", &[7u8; 600]), ("b", &[8u8; 600])]);
        let limits = ArchiveLimits {
            max_total: 1000,
            ..Default::default()
        };
        let (names, skips) = collect(big, &limits);
        assert_eq!(names, ["a"]);
        assert!(skips.last().unwrap().reason.contains("rest is not checked"));
    }

    #[test]
    fn not_a_zip_is_an_error() {
        assert!(walk(
            Cursor::new(b"nope".to_vec()),
            &ArchiveLimits::default(),
            &mut |_| {}
        )
        .is_err());
    }
}
