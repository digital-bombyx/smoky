//! Встроенный движок сигнатур ClamAV: читает базу, которую скачивает
//! `freshclam` (`main.cvd`, `daily.cld` …), и проверяет файлы прямо в
//! процессе smoky, без `clamd`.
//!
//! Поддерживается часть формата ClamAV, где ложные срабатывания
//! исключены или маловероятны:
//!
//! * `.hdb` / `.hsb` — MD5 / SHA-256 файла с размером;
//! * `.mdb` / `.msb` — MD5 / SHA-256 секции PE с размером;
//! * `.ndb` — байтовые шаблоны (полубайтовые маски, пропуски `{n-m}`,
//!   `*`) со смещениями `*`, `n`, `EOF-n`, `EP±n`, `Sx+n`, `SL+n` и сдвигом
//!   `,m`; тип файла — любой, PE, ELF, Mach-O, PDF;
//! * `.fp` / `.sfp` — белый список файлов, `.ign2` — отключённые сигнатуры.
//!
//! Чего нет: логических сигнатур `.ldb`, байт-кода, распаковки
//! упаковщиков и нормализации HTML/почты/текста. Шаблоны с альтернативами
//! `(a|b)`, отрицаниями и границами слов пропускаются, как и шаблоны без
//! четырёх подряд известных байтов на фиксированном расстоянии от начала
//! (их пришлось бы перебирать в каждой позиции). Полная проверка — по-прежнему `clamd` из комплекта.
//!
//! Устройство (загрузка CVD, хэши с размером, предфильтр по фиксированным
//! байтам шаблона) повторяет идеи ringeris
//! (<https://github.com/mel0k1/ringeris>, GPL-3.0, © mel0k1). Код написан
//! заново: исправлен порядок полей `.mdb` (размер секции идёт первым),
//! шаблоны с неподдерживаемыми конструкциями не ослабляются, а
//! отбрасываются, перебор всех позиций файла не используется, а вместо
//! автомата Aho-Corasick — битовая карта четырёхбайтовых опор (на сотнях
//! тысяч шаблонов автомат проверял около 10 МБ/с, карта — больше 100 МБ/с).
//!
//! Базы ClamAV принадлежат Cisco Talos и распространяются по их условиям;
//! smoky их не поставляет, а скачивает `freshclam` по запросу.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

/// Размер «любой» в хэш-сигнатуре (`*`).
const ANY_SIZE: u64 = u64::MAX;
/// Сколько шагов перебора пропусков даётся одной проверке шаблона.
const MATCH_STEPS: u32 = 1 << 20;
/// Длина опорной последовательности предфильтра: четыре подряд
/// известных байта на фиксированном расстоянии от начала шаблона.
const ANCHOR: usize = 4;
/// Битовая карта опор: 2^24 бит (2 МБ) — почти все позиции файла
/// отсекаются одной проверкой бита.
const FILTER_BITS: u32 = 24;
/// Уровень возможностей движка ClamAV, с которым сравниваются поля
/// `MinFL`/`MaxFL`: сигнатуры «только для старых движков» пропускаются.
const ENGINE_FLEVEL: u32 = 200;
/// Типы файлов `.ndb`, которые движок различает: любой, PE, ELF, Mach-O,
/// PDF. Остальные (HTML, почта, текст) ClamAV проверяет после
/// нормализации, по сырым байтам они срабатывали бы не так.
const TARGETS: [u8; 5] = [0, 1, 6, 9, 10];

/// Что загружено.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LoadStats {
    /// Хэши файлов (`.hdb`, `.hsb`).
    pub hashes: usize,
    /// Хэши секций PE (`.mdb`, `.msb`).
    pub sections: usize,
    /// Байтовые шаблоны (`.ndb`).
    pub patterns: usize,
    /// Белый список (`.fp`, `.sfp`).
    pub whitelist: usize,
    /// Сигнатуры, которые движок не поддерживает (`.ldb`, байт-код,
    /// сложные шаблоны): их проверяет только `clamd`.
    pub unsupported: usize,
    /// Части базы: `daily 27480`, `main 62`.
    pub parts: Vec<String>,
    /// Файлы базы, которые не прочитались.
    pub errors: Vec<String>,
}

impl LoadStats {
    pub fn total(&self) -> usize {
        self.hashes + self.sections + self.patterns
    }
}

/// Ссылка на имя сигнатуры в общем буфере.
#[derive(Debug, Clone, Copy)]
struct NameRef {
    off: u32,
    len: u32,
}

#[derive(Debug)]
struct HashEntry<const N: usize> {
    hash: [u8; N],
    /// Размер; `u32::MAX` — любой.
    size: u32,
    name: NameRef,
}

/// Хэши, отсортированные для двоичного поиска: миллионы записей без
/// накладных расходов хэш-таблицы на строки.
#[derive(Debug, Default)]
struct HashTable<const N: usize> {
    entries: Vec<HashEntry<N>>,
    /// Размеры, для которых есть записи (отсортированы).
    sizes: Vec<u32>,
    any_size: bool,
}

impl<const N: usize> HashTable<N> {
    /// Добавить запись; файлов больше 4 ГБ smoky не проверяет.
    fn insert(&mut self, hash: [u8; N], size: u64, name: NameRef) -> bool {
        let size = if size == ANY_SIZE {
            self.any_size = true;
            u32::MAX
        } else {
            match u32::try_from(size) {
                Ok(s) if s != u32::MAX => s,
                _ => return false,
            }
        };
        self.sizes.push(size);
        self.entries.push(HashEntry { hash, size, name });
        true
    }

    fn finish(&mut self) {
        self.entries
            .sort_unstable_by(|a, b| a.hash.cmp(&b.hash).then(a.size.cmp(&b.size)));
        self.entries
            .dedup_by(|a, b| a.hash == b.hash && a.size == b.size);
        self.entries.shrink_to_fit();
        self.sizes.sort_unstable();
        self.sizes.dedup();
        self.sizes.shrink_to_fit();
    }

    /// Есть ли записи для такого размера: иначе хэш можно не считать.
    fn wants(&self, size: u64) -> bool {
        self.any_size || u32::try_from(size).is_ok_and(|s| self.sizes.binary_search(&s).is_ok())
    }

    fn find(&self, hash: &[u8; N], size: u64) -> Option<NameRef> {
        let size = u32::try_from(size).ok()?;
        let start = self.entries.partition_point(|e| e.hash < *hash);
        self.entries[start..]
            .iter()
            .take_while(|e| e.hash == *hash)
            .find(|e| e.size == size || e.size == u32::MAX)
            .map(|e| e.name)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Часть шаблона.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    Bytes {
        val: Vec<u8>,
        mask: Vec<u8>,
    },
    /// Пропуск от `min` до `max` байтов; `None` — сколько угодно.
    Gap {
        min: u32,
        max: Option<u32>,
    },
}

/// Откуда отсчитывается смещение шаблона.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Base {
    Abs(u64),
    EofMinus(u64),
    Ep(i64),
    Section(usize, u64),
    LastSection(u64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Offset {
    base: Base,
    /// Начало шаблона — в пределах `[смещение, смещение + shift]`.
    shift: u64,
}

#[derive(Debug)]
struct NdbSig {
    name: NameRef,
    target: u8,
    offset: Option<Offset>,
    parts: Vec<Part>,
    /// Где в шаблоне начинается опорная последовательность предфильтра.
    anchor_at: usize,
}

/// Загруженная база.
#[derive(Default)]
pub struct ClamDb {
    names: String,
    md5: HashTable<16>,
    sha256: HashTable<32>,
    sect_md5: HashTable<16>,
    sect_sha256: HashTable<32>,
    fp_md5: HashTable<16>,
    fp_sha256: HashTable<32>,
    ignored: HashSet<String>,
    sigs: Vec<NdbSig>,
    /// Опора (4 байта) → шаблоны с ней.
    anchors: HashMap<u32, Vec<u32>>,
    /// Битовая карта хэшей опор.
    filter: Vec<u64>,
    /// Шаблоны с заданным смещением: проверяются только там.
    anchored: Vec<u32>,
    pub stats: LoadStats,
    /// Отпечаток базы для кэша проверок: части и их версии.
    pub fingerprint: String,
}

impl std::fmt::Debug for ClamDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClamDb")
            .field("stats", &self.stats)
            .finish()
    }
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s.trim(), &mut out).ok()?;
    Some(out)
}

fn parse_size(s: &str) -> Option<u64> {
    match s.trim() {
        "*" => Some(ANY_SIZE),
        v => v.parse().ok(),
    }
}

/// Строка подходит этому движку по `MinFL`/`MaxFL`.
fn flevel_ok(min: Option<&str>, max: Option<&str>) -> bool {
    let min = min.and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(0);
    let max = max.and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(0);
    min <= ENGINE_FLEVEL && (max == 0 || max >= ENGINE_FLEVEL)
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// Разобрать шестнадцатеричное тело шаблона `.ndb`. `None` — в нём есть
/// то, чего движок не умеет.
fn parse_pattern(s: &str) -> Option<Vec<Part>> {
    let b = s.trim().as_bytes();
    let mut parts: Vec<Part> = Vec::new();
    let mut val = Vec::new();
    let mut mask = Vec::new();
    let nibble = |c: u8| -> Option<(u8, u8)> {
        match c {
            b'?' => Some((0, 0)),
            _ => Some(((c as char).to_digit(16)? as u8, 0xf)),
        }
    };
    let push_gap = |parts: &mut Vec<Part>, val: &mut Vec<u8>, mask: &mut Vec<u8>, min, max| {
        if !val.is_empty() {
            parts.push(Part::Bytes {
                val: std::mem::take(val),
                mask: std::mem::take(mask),
            });
        }
        match parts.last_mut() {
            Some(Part::Gap { min: a, max: b }) => {
                *a = a.saturating_add(min);
                *b = match (*b, max) {
                    (Some(x), Some(y)) => Some(x.saturating_add(y)),
                    _ => None,
                };
            }
            _ => parts.push(Part::Gap { min, max }),
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => {
                let end = i + b[i..].iter().position(|&c| c == b'}')?;
                let inner = std::str::from_utf8(&b[i + 1..end]).ok()?;
                let (min, max) = match inner.split_once('-') {
                    Some(("", hi)) => (0, Some(hi.parse().ok()?)),
                    Some((lo, "")) => (lo.parse().ok()?, None),
                    Some((lo, hi)) => {
                        let (lo, hi): (u32, u32) = (lo.parse().ok()?, hi.parse().ok()?);
                        if hi < lo {
                            return None;
                        }
                        (lo, Some(hi))
                    }
                    None => {
                        let n = inner.parse().ok()?;
                        (n, Some(n))
                    }
                };
                push_gap(&mut parts, &mut val, &mut mask, min, max);
                i = end + 1;
            }
            b'*' => {
                push_gap(&mut parts, &mut val, &mut mask, 0, None);
                i += 1;
            }
            c if c == b'?' || c.is_ascii_hexdigit() => {
                let (hv, hm) = nibble(c)?;
                let (lv, lm) = nibble(*b.get(i + 1)?)?;
                val.push(hv << 4 | lv);
                mask.push(hm << 4 | lm);
                i += 2;
            }
            // Альтернативы, отрицания, границы слов и строк, якоря […]
            _ => return None,
        }
    }
    if !val.is_empty() {
        parts.push(Part::Bytes { val, mask });
    }
    let fixed: usize = parts
        .iter()
        .map(|p| match p {
            Part::Bytes { mask, .. } => mask.iter().filter(|&&m| m == 0xff).count(),
            Part::Gap { .. } => 0,
        })
        .sum();
    let bytes_at_ends = matches!(parts.first(), Some(Part::Bytes { .. }))
        && matches!(parts.last(), Some(Part::Bytes { .. }));
    (bytes_at_ends && fixed >= 2).then_some(parts)
}

/// Насколько опора редка в обычных файлах: больше разных байтов и меньше
/// нулей, `FF`, `NOP`, `INT3` и пробелов — меньше лишних проверок.
fn anchor_rank(w: &[u8]) -> i32 {
    let mut seen = [false; 256];
    let mut distinct = 0;
    let mut common = 0;
    for &b in w {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        if matches!(b, 0x00 | 0xff | 0x90 | 0xcc | 0x20) {
            common += 1;
        }
    }
    distinct * 4 - common
}

/// Опора шаблона: четыре известных байта, положение которых от начала
/// шаблона фиксировано (до первого пропуска переменной длины), — самые
/// редкие из возможных: `(смещение, байты)`.
fn anchor(parts: &[Part]) -> Option<(usize, [u8; ANCHOR])> {
    let mut best: Option<(i32, usize, [u8; ANCHOR])> = None;
    let mut at = 0usize;
    for p in parts {
        match p {
            Part::Bytes { val, mask } => {
                for i in 0..val.len().saturating_sub(ANCHOR - 1) {
                    if mask[i..i + ANCHOR].iter().all(|&m| m == 0xff) {
                        let w: [u8; ANCHOR] = val[i..i + ANCHOR].try_into().ok()?;
                        let rank = anchor_rank(&w);
                        if best.is_none_or(|(r, _, _)| rank > r) {
                            best = Some((rank, at + i, w));
                        }
                    }
                }
                at += val.len();
            }
            Part::Gap { min, max } if Some(*min) == *max => at += *min as usize,
            Part::Gap { .. } => break,
        }
    }
    best.map(|(_, at, w)| (at, w))
}

fn filter_bit(w: u32) -> usize {
    (w.wrapping_mul(0x9e37_79b1) >> (32 - FILTER_BITS)) as usize
}

fn parse_offset(s: &str) -> Result<Option<Offset>, ()> {
    let s = s.trim();
    if s == "*" {
        return Ok(None);
    }
    let (main, shift) = match s.split_once(',') {
        Some((m, sh)) => (m, sh.parse::<u64>().map_err(|_| ())?),
        None => (s, 0),
    };
    let num = |v: &str| v.parse::<u64>().map_err(|_| ());
    let base = if let Some(v) = main.strip_prefix("EOF-") {
        Base::EofMinus(num(v)?)
    } else if let Some(v) = main.strip_prefix("EP+") {
        Base::Ep(num(v)? as i64)
    } else if let Some(v) = main.strip_prefix("EP-") {
        Base::Ep(-(num(v)? as i64))
    } else if let Some(v) = main.strip_prefix("SL+") {
        Base::LastSection(num(v)?)
    } else if let Some(v) = main.strip_prefix('S') {
        let (idx, add) = v.split_once('+').ok_or(())?;
        Base::Section(idx.parse().map_err(|_| ())?, num(add)?)
    } else {
        Base::Abs(num(main)?)
    };
    Ok(Some(Offset { base, shift }))
}

/// Нужное из заголовков PE: смещение точки входа в файле и секции
/// (`PointerToRawData`, `SizeOfRawData`).
#[derive(Debug, Default)]
struct PeLayout {
    entry: Option<u64>,
    sections: Vec<(u64, u64)>,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Это PE (`MZ` и `PE\0\0` по `e_lfanew`).
pub(crate) fn is_pe(d: &[u8]) -> bool {
    d.starts_with(b"MZ")
        && u32_at(d, 0x3c)
            .and_then(|o| d.get(o as usize..(o as usize).checked_add(4)?))
            .is_some_and(|sig| sig == b"PE\0\0")
}

fn pe_layout(d: &[u8]) -> Option<PeLayout> {
    let pe = u32_at(d, 0x3c)? as usize;
    let coff = pe.checked_add(4)?;
    let count = u16_at(d, coff + 2)? as usize;
    let opt_size = u16_at(d, coff + 16)? as usize;
    let opt = coff + 20;
    let entry_rva = u32_at(d, opt + 16)?;
    let table = opt.checked_add(opt_size)?;
    let mut raw = Vec::new();
    for i in 0..count.min(96) {
        let s = table + i * 40;
        let (vsize, va, rsize, rptr) = (
            u32_at(d, s + 8)?,
            u32_at(d, s + 12)?,
            u32_at(d, s + 16)?,
            u32_at(d, s + 20)?,
        );
        raw.push((va, vsize, rptr, rsize));
    }
    let entry = raw.iter().find_map(|&(va, vsize, rptr, rsize)| {
        let end = va.saturating_add(vsize.max(rsize));
        (entry_rva >= va && entry_rva < end && entry_rva - va < rsize)
            .then(|| rptr as u64 + (entry_rva - va) as u64)
            .filter(|&o| o < d.len() as u64)
    });
    Some(PeLayout {
        entry,
        sections: raw
            .iter()
            .map(|&(_, _, rptr, rsize)| (rptr as u64, rsize as u64))
            .collect(),
    })
}

/// Тип файла в терминах `Target` из `.ndb`.
fn file_target(d: &[u8]) -> u8 {
    const MACHO: [[u8; 4]; 4] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
    ];
    if is_pe(d) {
        1
    } else if d.starts_with(b"\x7fELF") {
        6
    } else if d.len() >= 4 && MACHO.iter().any(|m| d[..4] == *m) {
        9
    } else if d[..d.len().min(1024)].windows(5).any(|w| w == b"%PDF-") {
        10
    } else {
        0
    }
}

fn bytes_at(val: &[u8], mask: &[u8], d: &[u8], at: usize) -> bool {
    match d.get(at..at + val.len()) {
        Some(w) => w
            .iter()
            .zip(val)
            .zip(mask)
            .all(|((&x, &v), &m)| x & m == v & m),
        None => false,
    }
}

/// Шаблон начинается в `at`. Пропуски перебираются с возвратом, но не
/// дольше `steps` шагов на всю проверку.
fn match_from(parts: &[Part], d: &[u8], at: usize, steps: &mut u32) -> bool {
    match parts {
        [] => true,
        [Part::Bytes { val, mask }, rest @ ..] => {
            bytes_at(val, mask, d, at) && match_from(rest, d, at + val.len(), steps)
        }
        [Part::Gap { min, max }, Part::Bytes { val, mask }, rest @ ..] => {
            let lo = at.saturating_add(*min as usize);
            let last = d.len().saturating_sub(val.len());
            let hi = max.map_or(last, |m| at.saturating_add(m as usize).min(last));
            let mut p = lo;
            while p <= hi {
                *steps = steps.saturating_sub(1);
                if *steps == 0 {
                    return false;
                }
                if bytes_at(val, mask, d, p) && match_from(rest, d, p + val.len(), steps) {
                    return true;
                }
                p += 1;
            }
            false
        }
        _ => false,
    }
}

impl ClamDb {
    fn name(&mut self, s: &str) -> NameRef {
        let r = NameRef {
            off: self.names.len() as u32,
            len: s.len() as u32,
        };
        self.names.push_str(s);
        r
    }

    fn name_str(&self, r: NameRef) -> &str {
        &self.names[r.off as usize..(r.off + r.len) as usize]
    }

    /// Загрузить базу из папки: контейнеры `.cvd`/`.cld` и отдельные
    /// файлы сигнатур. Из двух версий одной части (`daily.cvd` и
    /// `daily.cld`) берётся более новая.
    pub fn load_dir(dir: &Path) -> Result<ClamDb, String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        let mut db = ClamDb::default();
        let mut containers: HashMap<String, (u32, std::path::PathBuf)> = HashMap::new();
        for p in &paths {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if name.ends_with(".cvd") || name.ends_with(".cld") {
                let stem = name[..name.len() - 4].to_string();
                let version = read_header(p).map(|h| h.version).unwrap_or(0);
                if containers.get(&stem).is_none_or(|(v, _)| version > *v) {
                    containers.insert(stem, (version, p.clone()));
                }
            } else if is_sig_file(&name) {
                match std::fs::read(p) {
                    Ok(b) => db.load_text(&name, &String::from_utf8_lossy(&b)),
                    Err(e) => db.stats.errors.push(format!("{name}: {e}")),
                }
                db.stats.parts.push(name);
            }
        }
        let mut containers: Vec<_> = containers.into_iter().collect();
        containers.sort();
        for (stem, (version, path)) in containers {
            match db.load_container(&path) {
                Ok(()) => db.stats.parts.push(format!("{stem} {version}")),
                Err(e) => db.stats.errors.push(format!("{}: {e}", path.display())),
            }
        }
        db.finish();
        if db.stats.total() == 0 {
            return Err(if db.stats.errors.is_empty() {
                format!("no ClamAV signatures in {}", dir.display())
            } else {
                db.stats.errors.join("; ")
            });
        }
        Ok(db)
    }

    fn load_container(&mut self, path: &Path) -> Result<(), String> {
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut header = [0u8; 512];
        f.read_exact(&mut header).map_err(|e| e.to_string())?;
        if !header.starts_with(b"ClamAV-VDB:") {
            return Err("not a ClamAV database".into());
        }
        let mut body = Vec::new();
        f.read_to_end(&mut body).map_err(|e| e.to_string())?;
        // CVD — tar в gzip, CLD (после применения cdiff) — обычно без сжатия
        let reader: Box<dyn Read> = if body.starts_with(&[0x1f, 0x8b]) {
            Box::new(flate2::read::GzDecoder::new(&body[..]))
        } else {
            Box::new(&body[..])
        };
        let mut tar = tar::Archive::new(reader);
        for entry in tar.entries().map_err(|e| e.to_string())? {
            let mut entry = entry.map_err(|e| e.to_string())?;
            let name = entry
                .path()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !is_sig_file(&name) {
                if is_unsupported_file(&name) {
                    self.stats.unsupported += count_lines(&mut entry);
                }
                continue;
            }
            let mut text = Vec::new();
            entry.read_to_end(&mut text).map_err(|e| e.to_string())?;
            self.load_text(&name, &String::from_utf8_lossy(&text));
        }
        Ok(())
    }

    /// Разобрать один файл сигнатур по его расширению.
    pub fn load_text(&mut self, file_name: &str, text: &str) {
        let ext = file_name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "hdb" | "hsb" => {
                for l in lines(text) {
                    let f: Vec<&str> = l.split(':').collect();
                    let ok = f.len() >= 3 && flevel_ok(f.get(3).copied(), f.get(4).copied());
                    let (Some(size), true) = (f.get(1).and_then(|s| parse_size(s)), ok) else {
                        self.stats.unsupported += 1;
                        continue;
                    };
                    let hash = f[0].trim();
                    if hash.len() == 32 {
                        if let Some(h) = parse_hex::<16>(hash) {
                            let n = self.name(f[2]);
                            self.md5.insert(h, size, n);
                            continue;
                        }
                    } else if let Some(h) = parse_hex::<32>(hash) {
                        let n = self.name(f[2]);
                        self.sha256.insert(h, size, n);
                        continue;
                    }
                    self.stats.unsupported += 1;
                }
            }
            "mdb" | "msb" => {
                // PESectionSize:PESectionHash:MalwareName[:MinFL[:MaxFL]]
                for l in lines(text) {
                    let f: Vec<&str> = l.split(':').collect();
                    let ok = f.len() >= 3 && flevel_ok(f.get(3).copied(), f.get(4).copied());
                    let (Some(size), true) = (f.first().and_then(|s| parse_size(s)), ok) else {
                        self.stats.unsupported += 1;
                        continue;
                    };
                    let hash = f[1].trim();
                    if hash.len() == 32 {
                        if let Some(h) = parse_hex::<16>(hash) {
                            let n = self.name(f[2]);
                            self.sect_md5.insert(h, size, n);
                            continue;
                        }
                    } else if let Some(h) = parse_hex::<32>(hash) {
                        let n = self.name(f[2]);
                        self.sect_sha256.insert(h, size, n);
                        continue;
                    }
                    self.stats.unsupported += 1;
                }
            }
            "fp" | "sfp" => {
                for l in lines(text) {
                    let f: Vec<&str> = l.split(':').collect();
                    let Some(size) = f.get(1).and_then(|s| parse_size(s)) else {
                        continue;
                    };
                    let none = NameRef { off: 0, len: 0 };
                    if let Some(h) = parse_hex::<16>(f[0]) {
                        self.fp_md5.insert(h, size, none);
                    } else if let Some(h) = parse_hex::<32>(f[0]) {
                        self.fp_sha256.insert(h, size, none);
                    }
                }
            }
            "ign2" | "ign" => {
                // .ign2: Name[:md5]; старый .ign: db:line:Name
                for l in lines(text) {
                    let name = if ext == "ign" {
                        l.rsplit(':').next()
                    } else {
                        l.split(':').next()
                    };
                    if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
                        self.ignored.insert(n.to_string());
                    }
                }
            }
            "ndb" => {
                for l in lines(text) {
                    if !self.load_ndb_line(l) {
                        self.stats.unsupported += 1;
                    }
                }
            }
            _ => {}
        }
    }

    fn load_ndb_line(&mut self, line: &str) -> bool {
        // Name:Target:Offset:HexSig[:MinFL[:MaxFL]]
        let f: Vec<&str> = line.split(':').collect();
        if !(4..=6).contains(&f.len()) || !flevel_ok(f.get(4).copied(), f.get(5).copied()) {
            return false;
        }
        let target = match f[1].trim() {
            "*" => 0,
            t => match t.parse::<u8>() {
                Ok(t) if TARGETS.contains(&t) => t,
                _ => return false,
            },
        };
        let Ok(offset) = parse_offset(f[2]) else {
            return false;
        };
        let Some(parts) = parse_pattern(f[3]) else {
            return false;
        };
        let id = self.sigs.len() as u32;
        let anchor_at = if offset.is_some() {
            self.anchored.push(id);
            0
        } else {
            let Some((at, bytes)) = anchor(&parts) else {
                return false;
            };
            self.anchors
                .entry(u32::from_le_bytes(bytes))
                .or_default()
                .push(id);
            at
        };
        let name = self.name(f[0].trim());
        self.sigs.push(NdbSig {
            name,
            target,
            offset,
            parts,
            anchor_at,
        });
        true
    }

    /// Закончить загрузку: отсортировать хэши, построить предфильтр.
    pub(crate) fn finish(&mut self) {
        for t in [&mut self.md5, &mut self.sect_md5, &mut self.fp_md5] {
            t.finish();
        }
        for t in [&mut self.sha256, &mut self.sect_sha256, &mut self.fp_sha256] {
            t.finish();
        }
        self.filter = vec![0u64; (1usize << FILTER_BITS) / 64];
        for &w in self.anchors.keys() {
            let b = filter_bit(w);
            self.filter[b / 64] |= 1 << (b % 64);
        }
        self.names.shrink_to_fit();
        self.stats.hashes = self.md5.len() + self.sha256.len();
        self.stats.sections = self.sect_md5.len() + self.sect_sha256.len();
        self.stats.patterns = self.sigs.len();
        self.stats.whitelist = self.fp_md5.len() + self.fp_sha256.len();
        let mut h = Sha256::new();
        h.update(b"clamsig1");
        for p in &self.stats.parts {
            h.update(p.as_bytes());
            h.update([0]);
        }
        h.update(self.stats.total().to_le_bytes());
        self.fingerprint = hex::encode(&h.finalize()[..16]);
    }

    fn resolve(&self, o: &Offset, d: &[u8], pe: Option<&PeLayout>) -> Option<usize> {
        let at = match o.base {
            Base::Abs(n) => n,
            Base::EofMinus(n) => (d.len() as u64).checked_sub(n)?,
            Base::Ep(n) => pe?.entry?.checked_add_signed(n)?,
            Base::Section(i, n) => {
                let &(ptr, size) = pe?.sections.get(i)?;
                (size > 0).then_some(ptr + n)?
            }
            Base::LastSection(n) => {
                let &(ptr, size) = pe?.sections.last()?;
                (size > 0).then_some(ptr + n)?
            }
        };
        usize::try_from(at).ok()
    }

    /// Проверить содержимое файла. Возвращает имена сработавших сигнатур
    /// (без повторов); файл из белого списка — пустой список.
    pub fn scan(&self, d: &[u8]) -> Vec<String> {
        let size = d.len() as u64;
        let md5 = (self.md5.wants(size) || self.fp_md5.wants(size)).then(|| md5_of(d));
        let sha = (self.sha256.wants(size) || self.fp_sha256.wants(size)).then(|| sha256_of(d));
        if md5.is_some_and(|h| self.fp_md5.find(&h, size).is_some())
            || sha.is_some_and(|h| self.fp_sha256.find(&h, size).is_some())
        {
            return Vec::new();
        }
        let mut hits: Vec<NameRef> = Vec::new();
        hits.extend(md5.and_then(|h| self.md5.find(&h, size)));
        hits.extend(sha.and_then(|h| self.sha256.find(&h, size)));

        let target = file_target(d);
        let pe = (target == 1).then(|| pe_layout(d)).flatten();
        if let Some(pe) = &pe {
            for &(ptr, len) in &pe.sections {
                let Some(bytes) = (len > 0)
                    .then(|| d.get(ptr as usize..(ptr as usize).checked_add(len as usize)?))
                    .flatten()
                else {
                    continue;
                };
                if self.sect_md5.wants(len) {
                    hits.extend(self.sect_md5.find(&md5_of(bytes), len));
                }
                if self.sect_sha256.wants(len) {
                    hits.extend(self.sect_sha256.find(&sha256_of(bytes), len));
                }
            }
        }

        let applies = |s: &NdbSig| s.target == 0 || s.target == target;
        let mut found: HashSet<u32> = HashSet::new();
        if !self.anchors.is_empty() {
            for (pos, win) in d.windows(ANCHOR).enumerate() {
                let w = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
                let b = filter_bit(w);
                if self.filter[b / 64] & (1 << (b % 64)) == 0 {
                    continue;
                }
                let Some(ids) = self.anchors.get(&w) else {
                    continue;
                };
                for &id in ids {
                    let s = &self.sigs[id as usize];
                    if found.contains(&id) || !applies(s) {
                        continue;
                    }
                    let Some(start) = pos.checked_sub(s.anchor_at) else {
                        continue;
                    };
                    if match_from(&s.parts, d, start, &mut MATCH_STEPS.clone()) {
                        found.insert(id);
                    }
                }
            }
        }
        for &id in &self.anchored {
            let s = &self.sigs[id as usize];
            let Some(o) = s.offset.as_ref().filter(|_| applies(s)) else {
                continue;
            };
            let Some(start) = self.resolve(o, d, pe.as_ref()) else {
                continue;
            };
            let mut steps = MATCH_STEPS;
            let end = start.saturating_add(o.shift as usize).min(d.len());
            if (start..=end).any(|p| match_from(&s.parts, d, p, &mut steps)) {
                found.insert(id);
            }
        }
        hits.extend(found.into_iter().map(|id| self.sigs[id as usize].name));

        let mut names: Vec<String> = hits
            .into_iter()
            .map(|r| self.name_str(r))
            .filter(|n| !self.ignored.contains(*n))
            .map(str::to_string)
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}

fn md5_of(d: &[u8]) -> [u8; 16] {
    md5::Md5::digest(d).into()
}

fn sha256_of(d: &[u8]) -> [u8; 32] {
    Sha256::digest(d).into()
}

fn is_sig_file(name: &str) -> bool {
    [
        ".hdb", ".hsb", ".mdb", ".msb", ".ndb", ".fp", ".sfp", ".ign2", ".ign",
    ]
    .iter()
    .any(|e| name.ends_with(e))
}

/// Части базы, которые движок не читает, но учитывает в сводке.
fn is_unsupported_file(name: &str) -> bool {
    [
        ".ldb", ".cdb", ".cbc", ".idb", ".pdb", ".wdb", ".imp", ".crb", ".ndu", ".ldu", ".hdu",
        ".hsu", ".mdu", ".msu",
    ]
    .iter()
    .any(|e| name.ends_with(e))
}

fn count_lines(r: &mut impl Read) -> usize {
    let mut buf = [0u8; 64 * 1024];
    let mut n = 0;
    while let Ok(k) = r.read(&mut buf) {
        if k == 0 {
            break;
        }
        n += buf[..k].iter().filter(|&&b| b == b'\n').count();
    }
    n
}

/// Заголовок CVD/CLD: `ClamAV-VDB:дата:версия:сигнатур:…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvdHeader {
    pub version: u32,
    pub signatures: u64,
}

pub fn read_header(path: &Path) -> Option<CvdHeader> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = [0u8; 512];
    f.read_exact(&mut h).ok()?;
    let text = String::from_utf8_lossy(&h);
    let f: Vec<&str> = text.strip_prefix("ClamAV-VDB:")?.split(':').collect();
    Some(CvdHeader {
        version: f.get(1)?.trim().parse().ok()?,
        signatures: f.get(2)?.trim().parse().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(files: &[(&str, &str)]) -> ClamDb {
        let mut db = ClamDb::default();
        for (n, t) in files {
            db.load_text(n, t);
        }
        db.finish();
        db
    }

    #[test]
    fn hash_signatures_need_matching_size() {
        let data = b"hello smoky";
        let md5 = hex::encode(md5_of(data));
        let sha = hex::encode(sha256_of(data));
        let d = db(&[
            (
                "a.hdb",
                &format!("{md5}:11:Test.Md5-1\n{md5}:12:Test.WrongSize-1"),
            ),
            ("a.hsb", &format!("{sha}:*:Test.Sha-1:73")),
        ]);
        assert_eq!(d.scan(data), ["Test.Md5-1", "Test.Sha-1"]);
        assert!(d.scan(b"other").is_empty());
        // Белый список снимает всё, .ign2 — одну сигнатуру
        let d2 = db(&[
            ("a.hdb", &format!("{md5}:11:Test.Md5-1")),
            ("a.hsb", &format!("{sha}:11:Test.Sha-1")),
            ("x.ign2", "Test.Sha-1"),
        ]);
        assert_eq!(d2.scan(data), ["Test.Md5-1"]);
        let d3 = db(&[
            ("a.hdb", &format!("{md5}:11:Test.Md5-1")),
            ("x.fp", &format!("{md5}:11:Clean")),
        ]);
        assert!(d3.scan(data).is_empty());
    }

    #[test]
    fn patterns() {
        let p = parse_pattern("4142??43{2-4}44*4546").unwrap();
        assert_eq!(p.len(), 5);
        assert_eq!(anchor(&p).map(|a| a.0), None, "only 2 fixed bytes in a row");
        let p = parse_pattern("41424344{2}4a4b").unwrap();
        assert_eq!(anchor(&p), Some((0, *b"ABCD")));
        let p = parse_pattern("41{2}4a4b4c4d").unwrap();
        assert_eq!(anchor(&p), Some((3, *b"JKLM")));
        // Нули — плохая опора: берём окно с разными байтами
        let p = parse_pattern("00000000{4}00004142434400").unwrap();
        assert_eq!(anchor(&p), Some((10, *b"ABCD")));
        assert!(parse_pattern("41(42|43)44").is_none());
        assert!(parse_pattern("4142(B)").is_none());
        assert!(parse_pattern("{2}4142").is_none());
        assert!(parse_pattern("41*").is_none());

        let mut steps = MATCH_STEPS;
        let p = parse_pattern("41424344{1-3}4a?b*5a5a").unwrap();
        assert!(match_from(&p, b"ABCDxxJkyyyZZ", 0, &mut steps));
        assert!(!match_from(&p, b"ABCDxxxxJkZZ", 0, &mut steps));
        // Возврат: первый «J» не подходит, второй — да
        let p = parse_pattern("414243{0-5}4a4b").unwrap();
        assert!(match_from(&p, b"ABCJxJK", 0, &mut steps));
    }

    #[test]
    fn ndb_with_targets_and_offsets() {
        let d = db(&[(
            "t.ndb",
            "Test.Any-1:0:*:6576696c636f6465\n\
             Test.Eof-1:0:EOF-4:54414c4c\n\
             Test.Abs-1:0:2,3:6576696c\n\
             Test.PeOnly-1:1:*:6576696c636f6465\n\
             Test.Html-1:3:*:6576696c636f6465\n\
             Test.Alt-1:0:*:65(76|77)696c\n\
             Test.Old-1:0:*:6576696c636f6465:20:50",
        )]);
        assert_eq!(d.stats.patterns, 4);
        assert_eq!(d.stats.unsupported, 3);
        let hits = d.scan(b"xxxevilcode..TALL");
        assert_eq!(hits, ["Test.Abs-1", "Test.Any-1", "Test.Eof-1"]);
        assert!(d.scan(b"nothing here").is_empty());
    }

    #[test]
    fn pe_entry_point_and_sections() {
        use crate::pe::tests::{build_pe, Sec};
        let code = b"\x55\x8b\xec\xe8MALWARE-STUB".to_vec();
        let pe = build_pe(
            &[Sec {
                name: ".text",
                characteristics: 0x6000_0020,
                data: code.clone(),
            }],
            0,
            &["kernel32.dll!ExitProcess"],
        );
        let layout = pe_layout(&pe).unwrap();
        let (ptr, size) = layout.sections[0];
        assert_eq!(layout.entry, Some(ptr));
        let section = &pe[ptr as usize..(ptr + size) as usize];
        let d = db(&[
            (
                "t.ndb",
                "Test.Ep-1:1:EP+0:558bece84d414c\nTest.S0-1:1:S0+4:4d414c57",
            ),
            (
                "t.mdb",
                &format!("{size}:{}:Test.Section-1", hex::encode(md5_of(section))),
            ),
        ]);
        assert_eq!(d.scan(&pe), ["Test.Ep-1", "Test.S0-1", "Test.Section-1"]);
        // Не PE — шаблоны для PE не применяются
        assert!(d.scan(&code).is_empty());
    }

    #[test]
    fn loads_cvd_container() {
        let dir = std::env::temp_dir().join(format!("smoky-clamsig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let make = |sigs: &str, version: u32| {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(sigs.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, "daily.ndb", sigs.as_bytes())
                .unwrap();
            let body = tar.into_inner().unwrap();
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut gz, &body).unwrap();
            let body = gz.finish().unwrap();
            let mut out =
                format!("ClamAV-VDB:07 Dec 2026 10-00 +0000:{version}:1:90:x:x:x:0").into_bytes();
            out.resize(512, b' ');
            out.extend(body);
            out
        };
        std::fs::write(dir.join("daily.cvd"), make("Old.Sig-1:0:*:6f6c64736967", 1)).unwrap();
        std::fs::write(dir.join("daily.cld"), make("New.Sig-1:0:*:6e6577736967", 2)).unwrap();
        let d = ClamDb::load_dir(&dir).unwrap();
        assert_eq!(d.stats.parts, ["daily 2"]);
        assert_eq!(d.scan(b"..newsig.."), ["New.Sig-1"]);
        assert!(d.scan(b"..oldsig..").is_empty());
        assert!(!d.fingerprint.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
