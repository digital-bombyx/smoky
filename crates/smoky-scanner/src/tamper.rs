//! Правка кода в памяти процессов: сравнение с файлами на диске.
//!
//! - **Выключенные AMSI и ETW.** Вредонос переписывает в своём процессе
//!   начало функций `amsi.dll` (через них антивирус видит скрипты) и
//!   `ntdll.dll` (события для антивирусов), чтобы они сразу возвращали
//!   управление. Защиту страницы потом возвращают на обычную, поэтому
//!   искать участки RWX мало: сравниваем сами функции.
//! - **Подмена процесса (hollowing).** По адресу программы лежит не её
//!   файл: память не от образа, другой заголовок или код точки входа.
//!
//! Перехват сам по себе не вредонос: так работают антивирусы, античиты и
//! обновление Windows без перезагрузки. ALERT — только функция, которая
//! ничего не делает. Идея — Sanctum EDR, реализация своя.

use crate::memory::{is_dotnet_image, Target};
use serde::Serialize;
use smoky_core::{hidden, Finding, Severity};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub const CAT: &str = "Memory Tampering";

/// Модуль, загруженный в процесс.
#[derive(Debug, Clone)]
pub struct Module {
    pub path: String,
    pub base: u64,
    pub size: u64,
}

/// Открытый процесс. Первый модуль — сама программа.
pub trait ProcessView {
    fn modules(&self) -> &[Module];
    /// Прочитать до `len` байт; пусто — адрес недоступен.
    fn read(&self, addr: u64, len: usize) -> Vec<u8>;
    /// Память по адресу — отображение файла программы (`MEM_IMAGE`).
    /// `None` — узнать не удалось.
    fn is_image(&self, addr: u64) -> Option<bool>;
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}

const X86: u16 = 0x14c;
const X64: u16 = 0x8664;
/// Заголовков PE в начале файла и в памяти.
const HEAD: usize = 4096;
/// Больше таблицу перемещений не читаем.
const MAX_RELOC: u32 = 16 * 1024 * 1024;

/// Поля заголовка PE, одинаковые в файле и в памяти.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    machine: u16,
    timestamp: u32,
    size_of_image: u32,
    entry: u32,
}

#[derive(Debug, Clone, Copy)]
struct Section {
    rva: u32,
    size: u32,
    raw: u32,
    raw_size: u32,
    writable: bool,
}

fn header(d: &[u8]) -> Option<Header> {
    if !crate::clamsig::is_pe(d) {
        return None;
    }
    let pe = u32_at(d, 0x3c)? as usize;
    let opt = pe + 24;
    Some(Header {
        machine: u16_at(d, pe + 4)?,
        timestamp: u32_at(d, pe + 8)?,
        size_of_image: u32_at(d, opt + 56)?,
        entry: u32_at(d, opt + 16)?,
    })
}

/// Файл PE на диске. Читаем только нужные куски.
struct Disk {
    file: File,
    header: Header,
    dotnet: bool,
    sections: Vec<Section>,
    /// Каталог перемещений: адрес и размер.
    reloc: (u32, u32),
}

impl Disk {
    fn open(path: &str) -> Option<Self> {
        let mut file = File::open(path).ok()?;
        let mut head = Vec::new();
        (&mut file).take(HEAD as u64).read_to_end(&mut head).ok()?;
        let header = header(&head)?;
        let pe = u32_at(&head, 0x3c)? as usize;
        let count = u16_at(&head, pe + 6)? as usize;
        let opt = pe + 24;
        let table = opt + u16_at(&head, pe + 20)? as usize;
        let dirs = if u16_at(&head, opt)? == 0x20b {
            opt + 112
        } else {
            opt + 96
        };
        // Каталог № 5 — перемещения; каталогов может быть меньше
        let reloc = if u32_at(&head, dirs - 4)? > 5 {
            (u32_at(&head, dirs + 40)?, u32_at(&head, dirs + 44)?)
        } else {
            (0, 0)
        };
        let sections = (0..count)
            .map_while(|i| {
                let s = table + i * 40;
                Some(Section {
                    size: u32_at(&head, s + 8)?,
                    rva: u32_at(&head, s + 12)?,
                    raw_size: u32_at(&head, s + 16)?,
                    raw: u32_at(&head, s + 20)?,
                    writable: u32_at(&head, s + 36)? & 0x8000_0000 != 0,
                })
            })
            .collect();
        Some(Self {
            file,
            header,
            dotnet: is_dotnet_image(&head),
            sections,
            reloc,
        })
    }

    fn section(&self, rva: u32) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| rva >= s.rva && rva - s.rva < s.size.max(s.raw_size))
    }

    /// Байты файла по адресу в памяти, не дальше конца секции.
    fn bytes(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let s = *self.section(rva)?;
        let off = rva - s.rva;
        let len = len.min(s.raw_size.min(s.size).checked_sub(off)? as usize);
        self.file
            .seek(SeekFrom::Start(u64::from(s.raw) + u64::from(off)))
            .ok()?;
        let mut out = vec![0; len];
        self.file.read_exact(&mut out).ok()?;
        Some(out)
    }

    /// Какие байты участка загрузчик правит под адрес загрузки.
    fn relocated(&mut self, rva: u32, len: usize) -> Vec<bool> {
        let mut mask = vec![false; len];
        let (dir, size) = self.reloc;
        if dir == 0 || size > MAX_RELOC {
            return mask;
        }
        let Some(table) = self.bytes(dir, size as usize) else {
            return mask;
        };
        let start = i64::from(rva);
        let mut at = 0;
        while let (Some(page), Some(block)) = (u32_at(&table, at), u32_at(&table, at + 4)) {
            let block = block as usize;
            if block < 8 {
                break;
            }
            // Страница рядом с участком (правка бывает на стыке страниц)
            let page = i64::from(page);
            if page < start + len as i64 && page + 4096 + 8 > start {
                for i in 0..(block - 8) / 2 {
                    let Some(e) = u16_at(&table, at + 8 + i * 2) else {
                        break;
                    };
                    let width = match e >> 12 {
                        3 => 4,
                        10 => 8,
                        _ => continue,
                    };
                    let first = page + i64::from(e & 0xfff) - start;
                    for b in first..first + width {
                        if let Some(m) = usize::try_from(b).ok().and_then(|b| mask.get_mut(b)) {
                            *m = true;
                        }
                    }
                }
            }
            at += block;
        }
        mask
    }

    /// Код в памяти отличается от файла (без учёта перемещений).
    fn differs(&mut self, rva: u32, disk: &[u8], memory: &[u8]) -> bool {
        let n = disk.len().min(memory.len());
        if disk[..n] == memory[..n] {
            return false;
        }
        let mask = self.relocated(rva, n);
        (0..n).any(|i| disk[i] != memory[i] && !mask[i])
    }
}

/// Функция сразу возвращает управление, ничего не сделав: несколько
/// команд, которые готовят результат, и `ret`.
fn returns_at_once(code: &[u8]) -> bool {
    let mut at = 0;
    for _ in 0..6 {
        at += match code.get(at..).unwrap_or_default() {
            [0xc3 | 0xc2, ..] => return true,
            [0x90, ..] => 1,
            // endbr64
            [0xf3, 0x0f, 0x1e, 0xfa, ..] => 4,
            // xor eax, eax; sub eax, eax
            [0x31 | 0x33 | 0x29 | 0x2b, 0xc0, ..] => 2,
            [0x48, 0x31 | 0x33 | 0x29 | 0x2b, 0xc0, ..] => 3,
            // mov eax, число
            [0xb8, ..] => 5,
            [0x48, 0xc7, 0xc0, ..] => 7,
            [0x48, 0xb8, ..] => 10,
            // push число; pop eax
            [0x6a, _, 0x58, ..] => 3,
            _ => return false,
        };
    }
    false
}

/// Куда ведёт переход в начале функции.
fn jump_target(code: &[u8], addr: u64, x86: bool, p: &dyn ProcessView) -> Option<u64> {
    let near = |len: u64, d: i64| {
        let to = addr.wrapping_add(len).wrapping_add_signed(d);
        if x86 {
            to & 0xffff_ffff
        } else {
            to
        }
    };
    match code {
        [0xe9, ..] => Some(near(5, i64::from(u32_at(code, 1)? as i32))),
        [0xeb, d, ..] => Some(near(2, i64::from(*d as i8))),
        // jmp [адрес]
        [0xff, 0x25, ..] => {
            let d = u32_at(code, 2)?;
            if x86 {
                u32_at(&p.read(u64::from(d), 4), 0).map(u64::from)
            } else {
                u64_at(&p.read(near(6, i64::from(d as i32)), 8), 0)
            }
        }
        // mov rax, адрес; jmp rax
        [0x48, 0xb8, _, _, _, _, _, _, _, _, 0xff, 0xe0, ..] => u64_at(code, 2),
        [0x49, 0xbb, _, _, _, _, _, _, _, _, 0x41, 0xff, 0xe3, ..] => u64_at(code, 2),
        // mov eax, адрес; jmp eax и push адрес; ret
        [0xb8, _, _, _, _, 0xff, 0xe0, ..] | [0x68, _, _, _, _, 0xc3, ..] => {
            u32_at(code, 1).map(u64::from)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// Функция ничего не делает.
    Disabled,
    /// Переход в другое место или другая правка.
    Other,
}

/// Что сделали с функцией, код которой отличается от файла, и куда ведёт
/// переход, если он есть.
fn classify(code: &[u8], addr: u64, x86: bool, p: &dyn ProcessView) -> (Change, Option<u64>) {
    let (mut code, mut addr) = (code.to_vec(), addr);
    let mut target = None;
    // Переход часто идёт через промежуточный участок
    for _ in 0..4 {
        if returns_at_once(&code) {
            return (Change::Disabled, target);
        }
        let Some(to) = jump_target(&code, addr, x86, p) else {
            break;
        };
        target = Some(to);
        addr = to;
        code = p.read(to, 64);
    }
    (Change::Other, target)
}

/// Наблюдаемая функция: имя и её место в файле.
struct Function {
    name: String,
    rva: u32,
    code: Vec<u8>,
}

/// Библиотека Windows и её наблюдаемые функции.
struct Library {
    disk: Disk,
    functions: Vec<Function>,
}

impl Library {
    /// `len` — сколько байт функции сравнивать.
    fn load(path: &str, names: &[String], len: usize) -> Option<Self> {
        let mut disk = Disk::open(path)?;
        // Для ARM64 у файла другой код, сравнивать нечего
        if ![X86, X64].contains(&disk.header.machine) {
            return None;
        }
        let data = std::fs::read(path).ok()?;
        let pe = goblin::pe::PE::parse(&data).ok()?;
        let mut starts: Vec<u32> = pe.exports.iter().map(|e| e.rva as u32).collect();
        starts.sort_unstable();
        let mut functions = Vec::new();
        for e in &pe.exports {
            let Some(name) = e.name.filter(|n| names.iter().any(|x| x == n)) else {
                continue;
            };
            // Функция, переданная другой библиотеке, кода здесь не имеет
            if e.reexport.is_some() {
                continue;
            }
            let rva = e.rva as u32;
            // До следующей функции: чужую правку не приписываем этой
            let next = starts.iter().find(|s| **s > rva).copied();
            let len = next.map_or(len, |n| len.min((n - rva) as usize));
            if let Some(code) = disk.bytes(rva, len).filter(|c| !c.is_empty()) {
                functions.push(Function {
                    name: name.to_string(),
                    rva,
                    code,
                });
            }
        }
        (!functions.is_empty()).then_some(Self { disk, functions })
    }
}

/// Изменение в памяти одного процесса.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub name: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    pub what: String,
    /// Затронутые функции.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub checked: usize,
    /// Функций, код которых сверен с файлом.
    pub functions: usize,
    /// Нет доступа к памяти.
    pub denied: usize,
    /// Файл на диске новее запущенного: обновление до перезапуска.
    pub outdated: usize,
    /// Функция AMSI или ETW ничего не делает.
    pub disabled: Vec<Hit>,
    /// По адресу программы лежит не её файл.
    pub replaced: Vec<Hit>,
    /// Код или файл отличаются, но причина может быть обычной.
    pub changed: Vec<Hit>,
    /// Перехват функций ETW: антивирусы, античиты, обновления Windows.
    pub hooked: Vec<Hit>,
}

/// Проверка процессов. Библиотеки Windows разбираются один раз.
pub struct Checker {
    system_root: String,
    amsi: HashMap<u16, Library>,
    ntdll: HashMap<u16, Library>,
}

impl Checker {
    pub fn new(system_root: &str) -> Self {
        // Имена функций — любимые слова вредоносов, поэтому закодированы
        let amsi = [
            hidden!("AmsiScanBuffer"),
            hidden!("AmsiScanString"),
            hidden!("AmsiOpenSession"),
            hidden!("AmsiInitialize"),
        ];
        let etw = [
            hidden!("EtwEventWrite"),
            hidden!("EtwEventWriteEx"),
            hidden!("EtwEventWriteFull"),
            hidden!("EtwEventWriteTransfer"),
            hidden!("NtTraceEvent"),
        ];
        let load = |dll: &str, names: &[String], len| {
            ["System32", "SysWOW64"]
                .iter()
                .filter_map(|dir| {
                    let lib = Library::load(&format!(r"{system_root}\{dir}\{dll}"), names, len)?;
                    Some((lib.disk.header.machine, lib))
                })
                .collect()
        };
        Self {
            system_root: system_root.to_string(),
            // AMSI правят и внутри функции, поэтому сравниваем больше
            amsi: load("amsi.dll", &amsi, 512),
            ntdll: load("ntdll.dll", &etw, 64),
        }
    }

    /// Проверить один процесс. `changed_at` — когда менялся файл
    /// программы (секунды Unix).
    pub fn check(
        &mut self,
        t: &Target,
        started: u64,
        p: &dyn ProcessView,
        changed_at: &dyn Fn(&str) -> Option<u64>,
        out: &mut Summary,
    ) {
        out.checked += 1;
        let hit = |what: String, functions: Vec<String>| Hit {
            name: t.name.clone(),
            pid: t.pid,
            exe: t.exe.clone(),
            what,
            functions,
        };
        for m in p.modules() {
            let file = m.path.rsplit('\\').next().unwrap_or_default();
            let amsi = file.eq_ignore_ascii_case("amsi.dll");
            if !amsi && !file.eq_ignore_ascii_case("ntdll.dll") {
                continue;
            }
            if amsi && !smoky_analysis::winpath::is_in_system_dirs(&m.path, &self.system_root) {
                out.changed.push(hit(
                    format!(
                        "loaded its own amsi.dll instead of the one from Windows: {}",
                        m.path
                    ),
                    Vec::new(),
                ));
                continue;
            }
            let Some(head) = header(&p.read(m.base, HEAD)) else {
                continue;
            };
            let libs = if amsi {
                &mut self.amsi
            } else {
                &mut self.ntdll
            };
            let Some(lib) = libs.get_mut(&head.machine) else {
                continue;
            };
            if head != lib.disk.header {
                // Windows обновилась, а процесс работает со старой DLL
                out.outdated += 1;
                continue;
            }
            let (mut off, mut other) = (Vec::new(), Vec::new());
            let mut targets: Vec<String> = Vec::new();
            for f in &lib.functions {
                let addr = m.base + u64::from(f.rva);
                let code = p.read(addr, f.code.len());
                if code.is_empty() {
                    continue;
                }
                out.functions += 1;
                if !lib.disk.differs(f.rva, &f.code, &code) {
                    continue;
                }
                let (change, target) = classify(&code, addr, head.machine == X86, p);
                if change == Change::Disabled {
                    off.push(f.name.clone());
                    continue;
                }
                other.push(f.name.clone());
                if let Some(to) = target {
                    let owner = p
                        .modules()
                        .iter()
                        .find(|m| to >= m.base && to - m.base < m.size)
                        .map_or("memory without a file", |m| m.path.as_str());
                    if !targets.iter().any(|t| t == owner) {
                        targets.push(owner.to_string());
                    }
                }
            }
            if !off.is_empty() {
                out.disabled.push(hit(
                    if amsi {
                        "script checks by the antivirus (AMSI) are switched off".into()
                    } else {
                        "event tracing (ETW) is switched off".into()
                    },
                    off,
                ));
            }
            if !other.is_empty() {
                let what = if targets.is_empty() {
                    "function code was changed".to_string()
                } else {
                    format!("calls are redirected to {}", targets.join(", "))
                };
                let list = if amsi {
                    &mut out.changed
                } else {
                    &mut out.hooked
                };
                list.push(hit(what, other));
            }
        }
        if let Some((replaced, what)) = Self::program(t, started, p, changed_at, out) {
            let list = if replaced {
                &mut out.replaced
            } else {
                &mut out.changed
            };
            list.push(hit(what, Vec::new()));
        }
    }

    /// Сама программа: `(подменена точно, что не так)`.
    fn program(
        t: &Target,
        started: u64,
        p: &dyn ProcessView,
        changed_at: &dyn Fn(&str) -> Option<u64>,
        out: &mut Summary,
    ) -> Option<(bool, String)> {
        let main = p.modules().first()?;
        if p.is_image(main.base) == Some(false) {
            return Some((
                true,
                "the memory of the program doesn't come from a file".into(),
            ));
        }
        let path = t.exe.as_deref().unwrap_or(&main.path);
        // Упаковщики стирают заголовок в памяти — сравнивать нечего
        let memory = header(&p.read(main.base, HEAD))?;
        let mut disk = Disk::open(path)?;
        // У программ .NET загрузчик Windows сам правит заголовок
        let same = if disk.dotnet {
            memory.timestamp == disk.header.timestamp
        } else {
            memory == disk.header
        };
        // Упаковщики распаковывают код поверх себя: их секция доступна на
        // запись. Обычный код в памяти меняться не должен.
        let code_changed = same
            && !disk.dotnet
            && memory.entry != 0
            && [X86, X64].contains(&memory.machine)
            && disk.section(memory.entry).is_some_and(|s| !s.writable)
            && disk.bytes(memory.entry, 64).is_some_and(|code| {
                let now = p.read(main.base + u64::from(memory.entry), code.len());
                disk.differs(memory.entry, &code, &now)
            });
        if same && !code_changed {
            return None;
        }
        // Файл поменяли после запуска: программа обновилась
        if started == 0 || changed_at(path).is_none_or(|at| at >= started) {
            out.outdated += 1;
            return None;
        }
        Some((
            false,
            if same {
                "the code at the program's entry point differs from its file"
            } else {
                "the program in memory is not the one in its file"
            }
            .into(),
        ))
    }
}

/// Время последней правки файла (ChangeTime NTFS), секунды Unix.
pub fn changed_at(path: &str) -> Option<u64> {
    let ticks = crate::cache::change_time(std::path::Path::new(path))?;
    // FILETIME — сотни наносекунд с 1601 года
    u64::try_from(ticks / 10_000_000 - 11_644_473_600).ok()
}

pub fn findings(s: &Summary) -> Vec<Finding> {
    let mut out = Vec::new();
    for (hits, severity, message, mitre) in [
        (
            &s.disabled,
            Severity::Alert,
            "Windows protection functions are switched off inside programs",
            ["T1562.001", "T1562.006"].as_slice(),
        ),
        (
            &s.replaced,
            Severity::Alert,
            "Programs run code that didn't come from their file",
            &["T1055.012"],
        ),
        (
            &s.changed,
            Severity::Warn,
            "Program code in memory differs from the files on disk",
            &["T1055", "T1562.001"],
        ),
        (
            &s.hooked,
            Severity::Info,
            "Programs with redirected event tracing functions",
            &["T1562.006"],
        ),
    ] {
        if !hits.is_empty() {
            out.push(
                Finding::new(CAT, severity, format!("{message} ({})", hits.len()))
                    .with_mitre(mitre.iter().map(|m| m.to_string()).collect())
                    .with_data(hits),
            );
        }
    }
    let mut msg = format!(
        "Compared protection functions and program code in memory with the files: {} process(es)",
        s.checked
    );
    if s.denied > 0 {
        msg.push_str(&format!(", no access to {}", s.denied));
    }
    if s.outdated > 0 {
        msg.push_str(&format!(
            ", updated on disk since start and not compared: {}",
            s.outdated
        ));
    }
    if s.checked > 0 && s.functions == 0 {
        // Например, Windows на ARM64: файлы библиотек там устроены иначе
        msg.push_str(", protection functions not checked");
    }
    out.push(Finding::new(CAT, Severity::Info, msg));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_functions_are_recognized() {
        for code in [
            &[0xc3u8][..],
            &[0xc2, 0x14, 0x00],
            &[0x33, 0xc0, 0xc3],
            &[0x48, 0x33, 0xc0, 0xc3],
            &[0xb8, 0x57, 0x00, 0x07, 0x80, 0xc3],
            &[0x90, 0x90, 0x31, 0xc0, 0xc2, 0x18, 0x00],
        ] {
            assert!(returns_at_once(code), "{code:02x?}");
        }
        for code in [
            &[][..],
            &[0x4c, 0x8b, 0xdc, 0x48, 0x83, 0xec, 0x58],
            &[0xb8, 0x5e, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3],
            &[0xe9, 0x00, 0x00, 0x00, 0x00],
        ] {
            assert!(!returns_at_once(code), "{code:02x?}");
        }
    }

    /// Процесс в тесте: файлы, разложенные в памяти, как это делает
    /// Windows, и правки поверх них.
    #[derive(Default)]
    struct Fake {
        modules: Vec<Module>,
        memory: Vec<(u64, Vec<u8>)>,
        private: bool,
    }

    impl Fake {
        fn load(&mut self, path: &str, shown: &str, base: u64) {
            let data = std::fs::read(path).unwrap();
            let disk = Disk::open(path).unwrap();
            let mut image = vec![0; disk.header.size_of_image as usize];
            image[..HEAD].copy_from_slice(&data[..HEAD]);
            for s in &disk.sections {
                let n = s.size.min(s.raw_size) as usize;
                let (rva, raw) = (s.rva as usize, s.raw as usize);
                image[rva..rva + n].copy_from_slice(&data[raw..raw + n]);
            }
            self.modules.push(Module {
                path: shown.into(),
                base,
                size: image.len() as u64,
            });
            self.memory.push((base, image));
        }

        fn patch(&mut self, addr: u64, bytes: &[u8]) {
            let (base, m) = self
                .memory
                .iter_mut()
                .find(|(b, m)| addr >= *b && addr - *b < m.len() as u64)
                .unwrap();
            let at = (addr - *base) as usize;
            m[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl ProcessView for Fake {
        fn modules(&self) -> &[Module] {
            &self.modules
        }
        fn read(&self, addr: u64, len: usize) -> Vec<u8> {
            self.memory
                .iter()
                .find(|(b, m)| addr >= *b && addr - *b < m.len() as u64)
                .map(|(b, m)| {
                    let at = (addr - b) as usize;
                    m[at..m.len().min(at + len)].to_vec()
                })
                .unwrap_or_default()
        }
        fn is_image(&self, _: u64) -> Option<bool> {
            Some(!self.private)
        }
    }

    const ROOT: &str = r"C:\Windows";
    const EXE: &str = r"C:\Windows\System32\notepad.exe";
    const AMSI: u64 = 0x7ff0_0000_0000;
    const NTDLL: u64 = 0x7ff1_0000_0000;
    const MAIN: u64 = 0x7ff2_0000_0000;

    fn process() -> Fake {
        let mut p = Fake::default();
        p.load(EXE, EXE, MAIN);
        for (dll, base) in [("amsi.dll", AMSI), ("ntdll.dll", NTDLL)] {
            let path = format!(r"{ROOT}\System32\{dll}");
            p.load(&path, &path, base);
        }
        p
    }

    fn run(c: &mut Checker, p: &Fake, changed: u64) -> Summary {
        let mut s = Summary::default();
        let t = Target {
            pid: 1,
            name: "notepad.exe".into(),
            exe: Some(EXE.into()),
        };
        c.check(&t, 100, p, &|_| Some(changed), &mut s);
        s
    }

    fn rva(libs: &HashMap<u16, Library>, name: &str) -> u64 {
        let f = libs[&X64].functions.iter().find(|f| f.name == name);
        u64::from(f.unwrap().rva)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn changes_in_memory_are_found() {
        let mut c = Checker::new(ROOT);
        let scan = AMSI + rva(&c.amsi, "AmsiScanBuffer");
        let etw = NTDLL + rva(&c.ntdll, "EtwEventWrite");
        let counts = |s: &Summary| {
            (
                s.disabled.len(),
                s.replaced.len(),
                s.changed.len(),
                s.hooked.len(),
                s.outdated,
            )
        };

        // Всё как в файлах
        assert_eq!(counts(&run(&mut c, &process(), 1)), (0, 0, 0, 0, 0));

        // AMSI и ETW выключены
        let mut p = process();
        p.patch(scan, &[0xb8, 0x57, 0, 7, 0x80, 0xc3]);
        p.patch(etw, &[0xc3]);
        let s = run(&mut c, &p, 1);
        assert_eq!(counts(&s), (2, 0, 0, 0, 0));
        assert_eq!(s.disabled[0].functions, ["AmsiScanBuffer"]);
        assert_eq!(findings(&s)[0].severity, Severity::Alert);

        // Через переход на пустую функцию
        let mut p = process();
        p.memory.push((0x1000, vec![0x31, 0xc0, 0xc3]));
        let mut jump = vec![0x48, 0xb8];
        jump.extend(0x1000u64.to_le_bytes());
        jump.extend([0xff, 0xe0]);
        p.patch(scan, &jump);
        assert_eq!(counts(&run(&mut c, &p, 1)), (1, 0, 0, 0, 0));

        // Правка внутри функции и обычный перехват ETW
        let mut p = process();
        p.patch(scan + 40, &[0xeb, 0x7f, 0xeb, 0x7f]);
        p.patch(etw, &[0xe9, 0, 0x10, 0, 0]);
        let s = run(&mut c, &p, 1);
        assert_eq!(counts(&s), (0, 0, 1, 1, 0));
        assert!(s.hooked[0].what.contains("ntdll.dll"), "{:?}", s.hooked);

        // Своя amsi.dll рядом с программой
        let mut p = process();
        p.modules[1].path = r"C:\Users\u\amsi.dll".into();
        assert_eq!(counts(&run(&mut c, &p, 1)), (0, 0, 1, 0, 0));

        // Программа не из файла
        let mut p = process();
        p.private = true;
        assert_eq!(counts(&run(&mut c, &p, 1)), (0, 1, 0, 0, 0));

        // Другая программа по адресу этой; файл новее запуска — обновление
        let mut p = process();
        let pe = u32_at(&p.read(MAIN, HEAD), 0x3c).unwrap();
        p.patch(MAIN + u64::from(pe) + 8, &[1, 2, 3, 4]);
        assert_eq!(counts(&run(&mut c, &p, 1)), (0, 0, 1, 0, 0));
        assert_eq!(counts(&run(&mut c, &p, 200)), (0, 0, 0, 0, 1));

        // Чужой код в точке входа
        let mut p = process();
        let entry = header(&p.read(MAIN, HEAD)).unwrap().entry;
        p.patch(MAIN + u64::from(entry), &[0xcc; 16]);
        assert_eq!(counts(&run(&mut c, &p, 1)), (0, 0, 1, 0, 0));
    }

    #[cfg(windows)]
    #[test]
    fn change_time_is_unix_seconds() {
        let f = std::env::temp_dir().join(format!("smoky-tamper-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        let at = changed_at(&f.to_string_lossy());
        std::fs::remove_file(&f).unwrap();
        let now = chrono::Utc::now().timestamp() as u64;
        assert!(at.unwrap().abs_diff(now) < 60, "{at:?} {now}");
    }
}
