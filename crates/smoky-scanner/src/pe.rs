//! Статический анализ PE-файлов: упаковщики, энтропия секций и оверлея,
//! секции W+X, точка входа вне кода, возможности по таблице импорта.
//!
//! Каждый признак по отдельности слабый: UPX, оверлей инсталлятора или
//! VirtualAllocEx встречаются и в обычном софте. Поэтому находка
//! появляется только при сочетании признаков (см. [`score`]), её оценка
//! ограничена `pe.max_score` (ниже ALERT) — эвристика не отправляет файл
//! в карантин, а валидная подпись понижает её до INFO.

use crate::scan::RuleMatch;
use goblin::pe::PE;
use smoky_core::rules::PeRules;
use std::collections::{BTreeSet, HashSet};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;

/// Энтропия секции с кодом, выше которой она, скорее всего, сжата или
/// зашифрована (обычный машинный код — 5.5–6.8 бит на байт).
const HIGH_ENTROPY: f64 = 7.2;
/// Меньшие куски не оцениваем: на них энтропия ненадёжна.
const MIN_ENTROPY_BYTES: usize = 4096;
/// Оверлей меньше этого не считаем признаком.
const MIN_OVERLAY_BYTES: usize = 64 * 1024;

/// Больше секций у настоящих программ почти не бывает, а поддельный
/// заголовок может объявить 65 тысяч.
const MAX_SECTIONS: usize = 96;

/// Один признак.
#[derive(Debug, Clone, PartialEq)]
pub struct Indicator {
    pub score: u32,
    pub reason: String,
    pub mitre: String,
}

/// Копия файла, в заголовке которого не больше [`MAX_SECTIONS`] секций;
/// `None` — их и так не больше. Разбор импорта и экспорта в goblin
/// перебирает секции для каждого имени.
fn fewer_sections(data: &[u8]) -> Option<Vec<u8>> {
    let lfanew = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let at = lfanew.checked_add(6)?;
    let count = u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?);
    (usize::from(count) > MAX_SECTIONS).then(|| {
        let mut d = data.to_vec();
        d[at..at + 2].copy_from_slice(&(MAX_SECTIONS as u16).to_le_bytes());
        d
    })
}

/// Обычный, не сжатый машинный код.
const PLAIN_CODE_ENTROPY: f64 = 6.9;
/// Меньше вирус в последнюю секцию не поместится.
const MIN_APPENDED_BYTES: u32 = 4096;

/// Среди секций нет известных упаковщиков.
fn packers_absent(names: &[String], rules: &PeRules) -> bool {
    !names.iter().any(|n| {
        let n = n.to_lowercase();
        rules.packer_sections.iter().any(|(s, _)| *s == n)
    })
}

/// Признаки PE-файла. `None` — это не PE или он не разбирается.
pub fn indicators(data: &[u8], rules: &PeRules) -> Option<Vec<Indicator>> {
    if data.len() < 64 || &data[..2] != b"MZ" {
        return None;
    }
    let fewer = fewer_sections(data);
    let truncated = fewer.is_some();
    let data = fewer.as_deref().unwrap_or(data);
    let opts = goblin::pe::options::ParseOptions::default()
        .with_parse_mode(goblin::options::ParseMode::Permissive)
        .with_parse_resources(false)
        .with_parse_tls_data(false);
    let mut out = Vec::new();
    // Упакованные файлы нередко ломают таблицу импорта нарочно: тогда
    // разбираем без неё, а сломанный импорт — сам по себе признак
    let pe = match PE::parse_with_opts(data, &opts) {
        Ok(pe) => pe,
        Err(_) => {
            let pe = PE::parse_with_opts(data, &opts.with_parse_imports(false)).ok()?;
            out.push(Indicator {
                score: 15,
                reason: "Malformed import table".into(),
                mitre: "T1027.002".into(),
            });
            pe
        }
    };
    let names: Vec<String> = pe
        .sections
        .iter()
        .map(|s| {
            s.name()
                .unwrap_or_default()
                .trim_end_matches('\0')
                .to_string()
        })
        .collect();

    // Упаковщик по имени секции
    let packers: BTreeSet<&str> = names
        .iter()
        .filter_map(|n| {
            let n = n.to_lowercase();
            rules
                .packer_sections
                .iter()
                .find(|(s, _)| *s == n)
                .map(|(_, p)| p.as_str())
        })
        .collect();
    if !packers.is_empty() {
        out.push(Indicator {
            score: 20,
            reason: format!(
                "Packed or protected: {}",
                packers.into_iter().collect::<Vec<_>>().join(", ")
            ),
            mitre: "T1027.002".into(),
        });
    }

    // Файловый вирус (Sality, Virut, Ramnit) дописывает себя в конец
    // чужой программы и делает последнюю секцию доступной на запись и
    // выполнение, а её собственный код остаётся как был. На 30 тысячах
    // обычных файлов такого сочетания не нашлось. Упаковщик похож, но код
    // программы у него сжат, а секции часто узнаются по имени.
    if !truncated && packers_absent(&names, rules) {
        if let Some((last, rest)) = pe.sections.split_last() {
            let intact = |s: &goblin::pe::section_table::SectionTable| {
                s.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
                    == IMAGE_SCN_MEM_EXECUTE
                    && s.size_of_raw_data as usize >= MIN_ENTROPY_BYTES
                    && raw(data, s.pointer_to_raw_data, s.size_of_raw_data)
                        .is_some_and(|b| entropy(b) < PLAIN_CODE_ENTROPY)
            };
            if last.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
                == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
                && last.size_of_raw_data >= MIN_APPENDED_BYTES
                && rest
                    .iter()
                    .find(|s| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
                    .is_some_and(intact)
            {
                out.push(Indicator {
                    score: 55,
                    reason: format!(
                        "Code appended to an ordinary program in the last section {}: a sign of a file virus",
                        names.last().map_or("", String::as_str)
                    ),
                    mitre: "T1554".into(),
                });
            }
        }
    }

    // Секции, доступные одновременно на запись и исполнение
    let wx: Vec<&str> = pe
        .sections
        .iter()
        .zip(&names)
        .filter(|(s, _)| {
            s.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
                == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
        })
        .map(|(_, n)| n.as_str())
        .collect();
    if !wx.is_empty() {
        out.push(Indicator {
            score: 20,
            reason: format!("Writable and executable section: {}", wx.join(", ")),
            mitre: "T1027.002".into(),
        });
    }

    // Точка входа вне секций с кодом или в последней секции. Когда видны
    // не все секции, судить о ней и об оверлее нельзя
    if !truncated && pe.entry != 0 && pe.sections.len() > 1 {
        let entry = pe.entry;
        let pos = pe.sections.iter().position(|s| {
            let size = s.virtual_size.max(s.size_of_raw_data);
            entry >= s.virtual_address && entry < s.virtual_address.saturating_add(size)
        });
        let executable = |i: usize| {
            pe.sections[i].characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0
        };
        let reason = match pos {
            None => Some("Entry point outside of all sections".to_string()),
            Some(i) if !executable(i) => {
                Some(format!("Entry point in non-code section {}", names[i]))
            }
            Some(i) if i == pe.sections.len() - 1 => {
                Some(format!("Entry point in the last section {}", names[i]))
            }
            _ => None,
        };
        if let Some(reason) = reason {
            out.push(Indicator {
                score: 15,
                reason,
                mitre: "T1027.002".into(),
            });
        }
    }

    // Сжатый или зашифрованный код. У настоящих файлов секции не
    // перекрываются, у поддельных все могут указывать на весь файл
    let mut budget = data.len().saturating_mul(4);
    let hot: Vec<String> = pe
        .sections
        .iter()
        .zip(&names)
        .filter(|(s, _)| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
        .filter_map(|(s, n)| {
            let bytes = raw(data, s.pointer_to_raw_data, s.size_of_raw_data)?;
            budget = budget.checked_sub(bytes.len())?;
            let e = entropy(bytes);
            (bytes.len() >= MIN_ENTROPY_BYTES && e > HIGH_ENTROPY).then(|| format!("{n} {e:.2}"))
        })
        .collect();
    if !hot.is_empty() {
        out.push(Indicator {
            score: 15,
            reason: format!("High-entropy code section: {}", hot.join(", ")),
            mitre: "T1027.002".into(),
        });
    }

    // Оверлей — данные после последней секции. Подпись Authenticode
    // тоже лежит в конце файла: её не считаем.
    let end = pe
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);
    let cert_start = pe
        .header
        .optional_header
        .and_then(|o| o.data_directories.get_certificate_table().copied())
        .filter(|d| d.size > 0 && d.virtual_address as usize >= end)
        .map_or(data.len(), |d| (d.virtual_address as usize).min(data.len()));
    if !truncated && end > 0 && cert_start > end && cert_start - end >= MIN_OVERLAY_BYTES {
        let overlay = &data[end..cert_start];
        let e = entropy(overlay);
        if e > 7.5 {
            out.push(Indicator {
                score: 10,
                reason: format!(
                    "Large encrypted or compressed overlay: {} KB, entropy {e:.2}",
                    overlay.len() / 1024
                ),
                mitre: "T1027".into(),
            });
        }
    }

    // Импорты
    let imports: HashSet<String> = pe.imports.iter().map(|i| i.name.to_lowercase()).collect();
    let dynamic = imports.contains("getprocaddress")
        && [
            "loadlibrarya",
            "loadlibraryw",
            "loadlibraryexa",
            "loadlibraryexw",
        ]
        .iter()
        .any(|f| imports.contains(*f));
    if dynamic && imports.len() <= 10 && pe.clr_data.is_none() {
        out.push(Indicator {
            score: 15,
            reason: format!(
                "Tiny import table ({} functions) resolving APIs at run time",
                imports.len()
            ),
            mitre: "T1027.007".into(),
        });
    }
    for cap in &rules.capabilities {
        if cap.matches(&imports) {
            out.push(Indicator {
                score: cap.score,
                reason: cap.name.clone(),
                mitre: cap.mitre.clone(),
            });
        }
    }
    Some(out)
}

/// Признаки упаковки (T1027.*) сильно связаны друг с другом: UPX сразу
/// даёт имя секции, W+X, высокую энтропию и точку входа в последней
/// секции. Поэтому они считаются одним признаком не выше этого.
const PACKING_CAP: u32 = 30;

/// Оценка сочетания признаков: сильнейший плюс половина остальных,
/// не выше `max_score`. Так одна упаковка или инъекционные API у
/// отладчика не дотягивают до порога, а их сочетание — дотягивает.
pub fn score(indicators: &[Indicator], rules: &PeRules) -> u32 {
    let (packing, other): (Vec<&Indicator>, Vec<&Indicator>) = indicators
        .iter()
        .partition(|i| i.mitre.starts_with("T1027"));
    let mut s: Vec<u32> = other.iter().map(|i| i.score).collect();
    let packing: Vec<u32> = packing.iter().map(|i| i.score).collect();
    if !packing.is_empty() {
        s.push(combine(packing).min(PACKING_CAP));
    }
    combine(s).min(rules.max_score)
}

fn combine(mut s: Vec<u32>) -> u32 {
    s.sort_unstable_by(|a, b| b.cmp(a));
    match s.split_first() {
        Some((top, rest)) => top + rest.iter().sum::<u32>() / 2,
        None => 0,
    }
}

/// Совпадение «правила» для отчёта, если сочетание признаков набрало
/// порог.
pub fn heuristic_match(data: &[u8], rules: &PeRules) -> Option<RuleMatch> {
    let found = indicators(data, rules)?;
    let score = score(&found, rules);
    if found.is_empty() || score < rules.report_score {
        return None;
    }
    let mitre: BTreeSet<&str> = found.iter().map(|i| i.mitre.as_str()).collect();
    Some(RuleMatch {
        rule: "SMOKY_PE_Heuristics".into(),
        namespace: "smoky-heuristics".into(),
        description: found
            .iter()
            .map(|i| i.reason.as_str())
            .collect::<Vec<_>>()
            .join("; "),
        author: "smoky".into(),
        score: i64::from(score),
        reference: format!(
            "MITRE ATT&CK {}",
            mitre.into_iter().collect::<Vec<_>>().join(", ")
        ),
        location: String::new(),
    })
}

/// Есть ли в PE таблица сертификатов (встроенная подпись Authenticode).
/// Дешёвая проверка по заголовкам: подпись проверяется только у таких
/// файлов, а не у каждого PE.
pub fn has_certificate(data: &[u8]) -> bool {
    let u16_at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if !data.starts_with(b"MZ") {
        return false;
    }
    let Some(pe) = u32_at(0x3c).map(|v| v as usize) else {
        return false;
    };
    if data.get(pe..pe + 4) != Some(&b"PE\0\0"[..]) {
        return false;
    }
    // Опциональный заголовок — после сигнатуры (4) и COFF-заголовка (20);
    // каталоги данных — со смещения 96 (PE32) или 112 (PE32+), запись
    // таблицы сертификатов — пятая (индекс 4), по 8 байт на запись
    let opt = pe + 24;
    let dirs = match u16_at(opt) {
        Some(0x10b) => opt + 96,
        Some(0x20b) => opt + 112,
        _ => return false,
    };
    let count = u32_at(dirs - 4).unwrap_or(0);
    count > 4 && u32_at(dirs + 4 * 8 + 4).is_some_and(|size| size > 0)
}

fn raw(data: &[u8], offset: u32, size: u32) -> Option<&[u8]> {
    let start = offset as usize;
    let end = start.checked_add(size as usize)?.min(data.len());
    (start < end).then(|| &data[start..end])
}

/// Энтропия Шеннона в битах на байт (0–8).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use smoky_core::Rules;

    /// Минимальный PE32 с заданными секциями и импортами (без реального
    /// кода: анализ статический, файл не запускается).
    pub(crate) struct Sec {
        pub name: &'static str,
        pub characteristics: u32,
        pub data: Vec<u8>,
    }

    pub(crate) fn build_pe(sections: &[Sec], entry_section: usize, imports: &[&str]) -> Vec<u8> {
        const FILE_ALIGN: usize = 0x200;
        const SECT_ALIGN: u32 = 0x1000;
        let align = |n: usize| n.div_ceil(FILE_ALIGN) * FILE_ALIGN;

        // Секция импорта добавляется последней
        let mut secs: Vec<(String, u32, Vec<u8>)> = sections
            .iter()
            .map(|s| (s.name.to_string(), s.characteristics, s.data.clone()))
            .collect();
        let va_size = |len: usize| (len.max(1) as u32).div_ceil(SECT_ALIGN) * SECT_ALIGN;
        let mut vas = Vec::new();
        let mut next_va = SECT_ALIGN;
        for (_, _, d) in &secs {
            vas.push(next_va);
            next_va += va_size(align(d.len().max(1)));
        }
        let idata_rva = next_va;
        if !imports.is_empty() {
            // IMAGE_IMPORT_DESCRIPTOR ×2, ILT, IAT, имена
            let n = imports.len();
            let desc = 0usize;
            let ilt = 40usize;
            let iat = ilt + (n + 1) * 4;
            let names = iat + (n + 1) * 4;
            let mut buf = vec![0u8; names];
            let mut name_rvas = Vec::new();
            for f in imports {
                name_rvas.push(idata_rva + buf.len() as u32);
                buf.extend_from_slice(&[0, 0]);
                buf.extend_from_slice(f.as_bytes());
                buf.push(0);
                if buf.len() % 2 == 1 {
                    buf.push(0);
                }
            }
            let dll_rva = idata_rva + buf.len() as u32;
            buf.extend_from_slice(b"kernel32.dll\0");
            for (i, r) in name_rvas.iter().enumerate() {
                buf[ilt + i * 4..ilt + i * 4 + 4].copy_from_slice(&r.to_le_bytes());
                buf[iat + i * 4..iat + i * 4 + 4].copy_from_slice(&r.to_le_bytes());
            }
            let w = |b: &mut Vec<u8>, at: usize, v: u32| {
                b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            };
            w(&mut buf, desc, idata_rva + ilt as u32);
            w(&mut buf, desc + 12, dll_rva);
            w(&mut buf, desc + 16, idata_rva + iat as u32);
            secs.push((".idata".into(), 0xC000_0040, buf));
            vas.push(idata_rva);
            next_va += va_size(align(secs.last().map_or(1, |s| s.2.len())));
        }

        let nsec = secs.len();
        let headers = align(0x80 + 4 + 20 + 224 + 40 * nsec);
        let mut out = vec![0u8; headers];
        out[0] = b'M';
        out[1] = b'Z';
        out[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let mut p = 0x80;
        out[p..p + 4].copy_from_slice(b"PE\0\0");
        p += 4;
        // COFF
        out[p..p + 2].copy_from_slice(&0x14cu16.to_le_bytes());
        out[p + 2..p + 4].copy_from_slice(&(nsec as u16).to_le_bytes());
        out[p + 16..p + 18].copy_from_slice(&224u16.to_le_bytes());
        out[p + 18..p + 20].copy_from_slice(&0x0102u16.to_le_bytes());
        p += 20;
        // Optional header PE32
        let opt = p;
        out[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        let entry = vas[entry_section];
        out[opt + 16..opt + 20].copy_from_slice(&entry.to_le_bytes());
        out[opt + 28..opt + 32].copy_from_slice(&0x40_0000u32.to_le_bytes());
        out[opt + 32..opt + 36].copy_from_slice(&SECT_ALIGN.to_le_bytes());
        out[opt + 36..opt + 40].copy_from_slice(&(FILE_ALIGN as u32).to_le_bytes());
        out[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
        out[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
        let image = next_va;
        out[opt + 56..opt + 60].copy_from_slice(&image.to_le_bytes());
        out[opt + 60..opt + 64].copy_from_slice(&(headers as u32).to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        out[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        if !imports.is_empty() {
            // Каталог импорта — запись 1
            let dd = opt + 96 + 8;
            out[dd..dd + 4].copy_from_slice(&idata_rva.to_le_bytes());
            out[dd + 4..dd + 8].copy_from_slice(&40u32.to_le_bytes());
        }
        p += 224;
        let mut raw_ptr = headers;
        let mut bodies = Vec::new();
        for (i, (name, ch, data)) in secs.iter().enumerate() {
            let mut n = [0u8; 8];
            n[..name.len().min(8)].copy_from_slice(&name.as_bytes()[..name.len().min(8)]);
            out[p..p + 8].copy_from_slice(&n);
            let raw_size = align(data.len().max(1));
            out[p + 8..p + 12].copy_from_slice(&(raw_size as u32).to_le_bytes());
            out[p + 12..p + 16].copy_from_slice(&vas[i].to_le_bytes());
            out[p + 16..p + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            out[p + 20..p + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
            out[p + 36..p + 40].copy_from_slice(&ch.to_le_bytes());
            p += 40;
            let mut body = data.clone();
            body.resize(raw_size, 0);
            bodies.push(body);
            raw_ptr += raw_size;
        }
        for b in bodies {
            out.extend(b);
        }
        out
    }

    pub(crate) const CODE: u32 = 0x6000_0020; // code | execute | read
    pub(crate) const DATA: u32 = 0xC000_0040; // initialized | read | write
    pub(crate) const RWX: u32 = 0xE000_0060;

    /// Псевдослучайные байты (энтропия около 8).
    pub(crate) fn noise(n: usize) -> Vec<u8> {
        let mut x: u32 = 0x1234_5678;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    fn plain_code() -> Vec<u8> {
        (0..8192u32).map(|i| (i % 7) as u8 * 3).collect()
    }

    pub(crate) fn packed_injector() -> Vec<u8> {
        build_pe(
            &[
                Sec {
                    name: "UPX0",
                    characteristics: RWX,
                    data: vec![],
                },
                Sec {
                    name: "UPX1",
                    characteristics: RWX,
                    data: noise(16384),
                },
            ],
            1,
            &[
                "LoadLibraryA",
                "GetProcAddress",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
            ],
        )
    }

    #[test]
    fn code_appended_to_a_program() {
        const RX: u32 = 0x6000_0020;
        const RWX: u32 = 0xE200_0060;
        // Код с невысокой энтропией и сжатый (псевдослучайный)
        let plain: Vec<u8> = (0..0x8000u32).map(|i| (i % 50) as u8).collect();
        let mut x = 1u32;
        let packed: Vec<u8> = (0..0x8000)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        let found = |code: &[u8], last: &'static str, flags: u32, entry: usize| {
            let sec = |name, characteristics, data: &[u8]| Sec {
                name,
                characteristics,
                data: data.to_vec(),
            };
            let secs = [sec(".text", RX, code), sec(last, flags, &packed)];
            let data = build_pe(&secs, entry, &[]);
            let rules = Rules::builtin();
            let m = heuristic_match(&data, &rules.pe)?;
            m.description.contains("file virus").then_some(m.score)
        };
        for entry in [0, 1] {
            let score = found(&plain, ".reloc", RWX, entry).unwrap();
            assert!((50..80).contains(&score), "{score}");
        }
        assert_eq!(found(&plain, ".reloc", 0x4200_0040, 0), None);
        // Упаковщик: код программы сжат или секция известна по имени
        assert_eq!(found(&packed, ".data2", RWX, 1), None);
        assert_eq!(found(&plain, ".bind", RWX, 1), None);
    }

    #[test]
    fn certificate_table_is_detected() {
        assert!(!has_certificate(&plain_code()));
        let mut pe = packed_injector();
        assert!(!has_certificate(&pe));
        // Запись 4 каталога данных: таблица сертификатов
        let dd = 0x80 + 24 + 96 + 4 * 8;
        pe[dd..dd + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[dd + 4..dd + 8].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(has_certificate(&pe));
        assert!(!has_certificate(b"MZ"));
        assert!(!has_certificate(&pe[..0x90]));
    }

    #[test]
    fn not_pe_is_ignored() {
        let r = Rules::builtin().pe;
        assert!(indicators(
            b"hello world, definitely not a PE file at all......................",
            &r
        )
        .is_none());
        assert!(indicators(b"MZ garbage", &r).is_none());
    }

    #[test]
    fn clean_pe_has_no_indicators() {
        let r = Rules::builtin().pe;
        let pe = build_pe(
            &[
                Sec {
                    name: ".text",
                    characteristics: CODE,
                    data: plain_code(),
                },
                Sec {
                    name: ".data",
                    characteristics: DATA,
                    data: vec![1; 512],
                },
            ],
            0,
            &["CreateFileW", "ReadFile", "CloseHandle"],
        );
        let found = indicators(&pe, &r).unwrap();
        assert!(found.is_empty(), "{found:?}");
        assert!(heuristic_match(&pe, &r).is_none());
    }

    #[test]
    fn upx_alone_is_below_threshold() {
        let r = Rules::builtin().pe;
        let pe = build_pe(
            &[
                Sec {
                    name: "UPX0",
                    characteristics: RWX,
                    data: vec![],
                },
                Sec {
                    name: "UPX1",
                    characteristics: RWX,
                    data: noise(16384),
                },
            ],
            1,
            &[
                "LoadLibraryA",
                "GetProcAddress",
                "VirtualProtect",
                "ExitProcess",
            ],
        );
        let found = indicators(&pe, &r).unwrap();
        assert!(found.iter().any(|i| i.reason.contains("UPX")));
        assert!(found
            .iter()
            .any(|i| i.reason.contains("Writable and executable")));
        assert!(found.iter().any(|i| i.reason.contains("High-entropy")));
        // Упаковка без вредных возможностей — не находка
        assert!(score(&found, &r) < r.report_score, "{found:?}");
        assert!(heuristic_match(&pe, &r).is_none());
    }

    #[test]
    fn injection_alone_is_below_threshold() {
        let r = Rules::builtin().pe;
        let pe = build_pe(
            &[Sec {
                name: ".text",
                characteristics: CODE,
                data: plain_code(),
            }],
            0,
            &[
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "CreateFileW",
                "ReadFile",
                "CloseHandle",
                "GetModuleHandleW",
                "Sleep",
                "ExitProcess",
                "HeapAlloc",
                "HeapFree",
            ],
        );
        let found = indicators(&pe, &r).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(heuristic_match(&pe, &r).is_none());
    }

    #[test]
    fn packed_injector_is_reported_below_alert() {
        let r = Rules::builtin().pe;
        let m = heuristic_match(&packed_injector(), &r).unwrap();
        assert!(m.score >= i64::from(r.report_score));
        assert!(m.score < crate::scan::ALERT_SCORE);
        assert!(m.description.contains("Process injection"));
        assert!(m.reference.contains("T1055"));
        assert!(m.reference.contains("T1027.002"));
    }

    #[test]
    fn thousands_of_overlapping_sections_are_cheap() {
        let r = Rules::builtin().pe;
        // 60 тысяч исполняемых секций, каждая — весь файл
        let table = 0x80 + 24 + 224;
        let count = 60_000usize;
        let mut pe = packed_injector();
        pe.resize(0x400, 0);
        let first: Vec<u8> = pe[table..table + 40].to_vec();
        pe.resize(table + count * 40, 0);
        pe.extend(noise(16 * 1024 * 1024));
        let size = pe.len() as u32;
        pe[0x86..0x88].copy_from_slice(&(count as u16).to_le_bytes());
        for i in 0..count {
            let s = &mut pe[table + i * 40..table + (i + 1) * 40];
            s.copy_from_slice(&first);
            s[16..20].copy_from_slice(&size.to_le_bytes());
            s[20..24].copy_from_slice(&0u32.to_le_bytes());
            s[36..40].copy_from_slice(&RWX.to_le_bytes());
        }
        let start = std::time::Instant::now();
        let found = indicators(&pe, &r).unwrap();
        // Без предела — 240 ГБ чтения из памяти
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
        assert!(
            found.iter().any(|i| i.reason.contains("High-entropy")),
            "{found:?}"
        );
    }

    #[test]
    fn overlay_after_sections_is_measured() {
        let r = Rules::builtin().pe;
        let mut pe = build_pe(
            &[Sec {
                name: ".text",
                characteristics: CODE,
                data: plain_code(),
            }],
            0,
            &["CreateFileW"],
        );
        pe.extend(noise(128 * 1024));
        let found = indicators(&pe, &r).unwrap();
        assert!(
            found.iter().any(|i| i.reason.contains("overlay")),
            "{found:?}"
        );
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        assert!(entropy(&noise(65536)) > 7.9);
    }
}
