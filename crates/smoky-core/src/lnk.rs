//! Разбор ярлыков Windows (`.lnk`) по открытой спецификации
//! [MS-SHLLINK]: куда ведёт ярлык, с какими аргументами и в каком окне
//! запускается. Только чтение полей, без обращения к файловой системе.
//!
//! Цель берётся по порядку: `LinkInfo` (локальный или сетевой путь) →
//! блок переменных окружения (`%windir%\…`) → список `IDList` (путь из
//! элементов оболочки) → относительный путь.

use serde::{Deserialize, Serialize};

const HEADER_SIZE: usize = 0x4C;
const CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const HAS_ID_LIST: u32 = 0x1;
const HAS_LINK_INFO: u32 = 0x2;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON_LOCATION: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;

const ENV_BLOCK: u32 = 0xA000_0001;
const ICON_ENV_BLOCK: u32 = 0xA000_0007;

/// Окно свёрнуто и не активируется: так прячут консоль запускаемой команды.
pub const SW_SHOWMINNOACTIVE: u32 = 7;

/// Строки длиннее не храним целиком (аргументы раздувают пробелами,
/// чтобы спрятать команду за краем окна свойств).
const MAX_STRING: usize = 8192;

/// Разобранный ярлык.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shortcut {
    /// Куда ведёт ярлык (может содержать `%переменные%`).
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arguments: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relative_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon_location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// 1 — обычное окно, 3 — развёрнутое, 7 — свёрнутое без активации.
    pub show_command: u32,
}

impl Shortcut {
    /// Цель и аргументы одной строкой — как команда, которую выполнит ярлык.
    pub fn command_line(&self) -> String {
        let target = if self.target.is_empty() {
            &self.relative_path
        } else {
            &self.target
        };
        let target = if target.contains(' ') {
            format!("\"{target}\"")
        } else {
            target.clone()
        };
        if self.arguments.is_empty() {
            target
        } else {
            format!("{target} {}", self.arguments.trim())
        }
    }

    /// Окно запускаемой программы свёрнуто и не получает фокус.
    pub fn hidden_window(&self) -> bool {
        self.show_command == SW_SHOWMINNOACTIVE
    }
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn clip(mut s: String) -> String {
    if s.len() > MAX_STRING {
        let mut end = MAX_STRING;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Строка ANSI до нуля (кодовую страницу не знаем: не-ASCII — как Latin-1).
fn ansi_z(d: &[u8], off: usize) -> Option<String> {
    let rest = d.get(off..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(clip(rest[..end].iter().map(|&b| b as char).collect()))
}

/// Строка UTF-16LE до нуля.
fn utf16_z(d: &[u8], off: usize) -> Option<String> {
    let rest = d.get(off..)?;
    let units: Vec<u16> = rest
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    Some(clip(String::from_utf16_lossy(&units)))
}

/// `LinkInfo`: локальный путь (база + суффикс) или сетевой ресурс.
fn link_info(d: &[u8]) -> Option<String> {
    let header = u32_at(d, 4)? as usize;
    let flags = u32_at(d, 8)?;
    let field = |off: usize| u32_at(d, off).map(|v| v as usize).filter(|&v| v > 0);
    let unicode = header >= 0x24;
    let suffix = if unicode {
        field(0x20).and_then(|o| utf16_z(d, o))
    } else {
        None
    }
    .or_else(|| field(0x18).and_then(|o| ansi_z(d, o)))
    .unwrap_or_default();
    if flags & 1 != 0 {
        let base = if unicode {
            field(0x1C).and_then(|o| utf16_z(d, o))
        } else {
            None
        }
        .or_else(|| field(0x10).and_then(|o| ansi_z(d, o)))?;
        if base.is_empty() {
            return None;
        }
        return Some(join(&base, &suffix));
    }
    if flags & 2 != 0 {
        // CommonNetworkRelativeLink: NetNameOffset по смещению 8
        let cnrl = field(0x14)?;
        let net = ansi_z(d, cnrl + u32_at(d, cnrl + 8)? as usize)?;
        if net.is_empty() {
            return None;
        }
        return Some(join(&net, &suffix));
    }
    None
}

fn join(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        base.to_string()
    } else if base.ends_with('\\') {
        format!("{base}{suffix}")
    } else {
        format!("{base}\\{suffix}")
    }
}

/// Имя из элемента `IDList` с файлом или папкой: длинное имя из блока
/// расширения 0xBEEF0004, иначе короткое (8.3).
fn file_item_name(item: &[u8]) -> Option<String> {
    let short = ansi_z(item, 12).filter(|s| !s.is_empty());
    // Последние два байта элемента — смещение блока расширения
    let ext = u16_at(item, item.len().checked_sub(2)?)? as usize;
    let long = (|| {
        if ext < 14 || u32_at(item, ext + 4)? != 0xBEEF_0004 {
            return None;
        }
        let version = u16_at(item, ext + 2)?;
        let mut off = 18;
        if version >= 7 {
            off += 18;
        }
        if version >= 3 {
            off += 2;
        }
        if version >= 9 {
            off += 4;
        }
        if version >= 8 {
            off += 4;
        }
        utf16_z(item, ext + off).filter(|s| !s.is_empty())
    })();
    long.or(short)
}

/// Путь из элементов оболочки: диск (`0x2F`) и элементы файлов и папок
/// (`0x3x`). Другие элементы (Мой компьютер, панель управления) пропускаем.
fn id_list_path(d: &[u8]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut off = 0;
    while let Some(size) = u16_at(d, off) {
        let size = size as usize;
        if size < 3 {
            break;
        }
        let item = d.get(off..off + size)?;
        let kind = item[2];
        if kind == 0x2F {
            if let Some(v) = ansi_z(item, 3).filter(|v| !v.is_empty()) {
                parts.clear();
                parts.push(v.trim_end_matches('\\').to_string());
            }
        } else if kind & 0x70 == 0x30 {
            if let Some(n) = file_item_name(item) {
                parts.push(n);
            }
        }
        off += size;
    }
    if parts.first().is_some_and(|p| p.ends_with(':')) {
        Some(parts.join("\\"))
    } else {
        None
    }
}

/// Разбирает ярлык; `None` — не ярлык или заголовок повреждён. Повреждённые
/// разделы после заголовка пропускаются: что успели прочитать — вернём.
pub fn parse(d: &[u8]) -> Option<Shortcut> {
    if u32_at(d, 0)? as usize != HEADER_SIZE || d.get(4..20)? != CLSID {
        return None;
    }
    let flags = u32_at(d, 0x14)?;
    let mut sc = Shortcut {
        show_command: u32_at(d, 0x3C)?,
        ..Default::default()
    };
    let mut off = HEADER_SIZE;
    let mut id_path = None;
    if flags & HAS_ID_LIST != 0 {
        let size = u16_at(d, off)? as usize;
        id_path = d.get(off + 2..off + 2 + size).and_then(id_list_path);
        off += 2 + size;
    }
    let mut info_path = None;
    if flags & HAS_LINK_INFO != 0 {
        let size = u32_at(d, off)? as usize;
        info_path = d.get(off..off + size).and_then(link_info);
        off += size;
    }
    let unicode = flags & IS_UNICODE != 0;
    let mut string = |present: bool| -> Option<String> {
        if !present {
            return Some(String::new());
        }
        let count = u16_at(d, off)? as usize;
        let len = if unicode { count * 2 } else { count };
        let raw = d.get(off + 2..off + 2 + len)?;
        off += 2 + len;
        Some(clip(if unicode {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            raw.iter().map(|&b| b as char).collect()
        }))
    };
    let strings = (|| {
        Some([
            string(flags & HAS_NAME != 0)?,
            string(flags & HAS_RELATIVE_PATH != 0)?,
            string(flags & HAS_WORKING_DIR != 0)?,
            string(flags & HAS_ARGUMENTS != 0)?,
            string(flags & HAS_ICON_LOCATION != 0)?,
        ])
    })();
    let complete = strings.is_some();
    if let Some([name, rel, wd, args, icon]) = strings {
        sc.description = name;
        sc.relative_path = rel;
        sc.working_dir = wd;
        sc.arguments = args;
        sc.icon_location = icon;
    }

    // ExtraData: блок переменных окружения задаёт цель вида %windir%\…
    let mut env_target = None;
    if complete {
        while let (Some(size), Some(sig)) = (u32_at(d, off), u32_at(d, off + 4)) {
            let size = size as usize;
            if size < 8 {
                break;
            }
            let Some(block) = d.get(off..off + size) else {
                break;
            };
            if sig == ENV_BLOCK && size >= 0x314 {
                env_target = utf16_z(block, 0x10C)
                    .filter(|s| !s.is_empty())
                    .or_else(|| ansi_z(block, 8).filter(|s| !s.is_empty()));
            } else if sig == ICON_ENV_BLOCK && size >= 0x314 && sc.icon_location.is_empty() {
                sc.icon_location = utf16_z(block, 0x10C).unwrap_or_default();
            }
            off += size;
        }
    }
    sc.target = info_path
        .or(env_target)
        .or(id_path)
        .unwrap_or_else(|| sc.relative_path.clone());
    Some(sc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn header(flags: u32, show: u32) -> Vec<u8> {
        let mut d = vec![0u8; HEADER_SIZE];
        d[0] = 0x4C;
        d[4..20].copy_from_slice(&CLSID);
        d[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        d[0x3C..0x40].copy_from_slice(&show.to_le_bytes());
        d
    }

    fn sd(s: &str) -> Vec<u8> {
        let mut v = (s.encode_utf16().count() as u16).to_le_bytes().to_vec();
        v.extend(utf16(s));
        v
    }

    fn link_info_local(path: &str) -> Vec<u8> {
        // Заголовок 0x1C (без Unicode-смещений), VolumeID опущен
        let mut li = vec![0u8; 0x1C];
        li[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        li[8..12].copy_from_slice(&1u32.to_le_bytes());
        li[0x10..0x14].copy_from_slice(&0x1Cu32.to_le_bytes());
        li.extend(path.as_bytes());
        li.push(0);
        let suffix_off = li.len() as u32;
        li[0x18..0x1C].copy_from_slice(&suffix_off.to_le_bytes());
        li.push(0);
        let size = li.len() as u32;
        li[0..4].copy_from_slice(&size.to_le_bytes());
        li
    }

    #[test]
    fn rejects_non_links() {
        assert!(parse(b"").is_none());
        assert!(parse(&[0u8; 200]).is_none());
        let mut d = header(0, 1);
        d[5] = 0;
        assert!(parse(&d).is_none());
    }

    #[test]
    fn local_target_with_arguments() {
        let mut d = header(
            HAS_LINK_INFO | HAS_WORKING_DIR | HAS_ARGUMENTS | IS_UNICODE,
            SW_SHOWMINNOACTIVE,
        );
        d.extend(link_info_local(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ));
        d.extend(sd(r"C:\Users\u"));
        d.extend(sd("-w hidden -enc SQBFAFgA"));
        d.extend(0u32.to_le_bytes());
        let sc = parse(&d).unwrap();
        assert_eq!(
            sc.target,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(sc.arguments, "-w hidden -enc SQBFAFgA");
        assert_eq!(sc.working_dir, r"C:\Users\u");
        assert!(sc.hidden_window());
        assert_eq!(
            sc.command_line(),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -w hidden -enc SQBFAFgA"
        );
    }

    #[test]
    fn env_block_target() {
        let mut d = header(HAS_ARGUMENTS | IS_UNICODE, 1);
        d.extend(sd("/c start x.exe"));
        let mut block = vec![0u8; 0x314];
        block[0..4].copy_from_slice(&0x314u32.to_le_bytes());
        block[4..8].copy_from_slice(&ENV_BLOCK.to_le_bytes());
        let t = utf16(r"%windir%\system32\cmd.exe");
        block[0x10C..0x10C + t.len()].copy_from_slice(&t);
        d.extend(block);
        d.extend(0u32.to_le_bytes());
        let sc = parse(&d).unwrap();
        assert_eq!(sc.target, r"%windir%\system32\cmd.exe");
        assert_eq!(
            sc.command_line(),
            r"%windir%\system32\cmd.exe /c start x.exe"
        );
        assert!(!sc.hidden_window());
    }

    #[test]
    fn id_list_target() {
        // Диск C:\ + папка Users (длинное имя в 0xBEEF0004 v9) + файл a.exe (8.3)
        let mut list = Vec::new();
        let mut drive = vec![0u8; 25];
        drive[2] = 0x2F;
        drive[3..6].copy_from_slice(b"C:\\");
        drive[0..2].copy_from_slice(&25u16.to_le_bytes());
        list.extend(drive);

        let mut dir = vec![0u8; 12];
        dir[2] = 0x31;
        dir.extend(b"USERS~1\0");
        if dir.len() % 2 == 1 {
            dir.push(0);
        }
        let ext_off = dir.len();
        let mut ext = vec![0u8; 46];
        ext[2..4].copy_from_slice(&9u16.to_le_bytes());
        ext[4..8].copy_from_slice(&0xBEEF_0004u32.to_le_bytes());
        ext.extend(utf16("Users Long"));
        ext.extend([0, 0]);
        ext.extend((ext_off as u16).to_le_bytes());
        let ext_len = ext.len() as u16;
        ext[0..2].copy_from_slice(&ext_len.to_le_bytes());
        dir.extend(ext);
        let n = dir.len() as u16;
        dir[0..2].copy_from_slice(&n.to_le_bytes());
        list.extend(dir);

        let mut file = vec![0u8; 12];
        file[2] = 0x32;
        file.extend(b"A.EXE\0");
        file.extend([0, 0]); // смещение расширения 0 — блока нет
        let n = file.len() as u16;
        file[0..2].copy_from_slice(&n.to_le_bytes());
        list.extend(file);
        list.extend([0, 0]);

        let mut d = header(HAS_ID_LIST, 1);
        d.extend((list.len() as u16).to_le_bytes());
        d.extend(list);
        d.extend(0u32.to_le_bytes());
        let sc = parse(&d).unwrap();
        assert_eq!(sc.target, r"C:\Users Long\A.EXE");
        assert_eq!(sc.command_line(), r#""C:\Users Long\A.EXE""#);
    }

    #[test]
    fn truncated_strings_keep_target() {
        let mut d = header(HAS_LINK_INFO | HAS_ARGUMENTS | IS_UNICODE, 1);
        d.extend(link_info_local(r"C:\a.exe"));
        d.extend(500u16.to_le_bytes()); // аргументы обрезаны
        let sc = parse(&d).unwrap();
        assert_eq!(sc.target, r"C:\a.exe");
        assert!(sc.arguments.is_empty());
    }
}
