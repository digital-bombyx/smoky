//! Съёмные диски (флешки): `autorun.inf`, ярлыки, скрытые папки и
//! исполняемые файлы в корне. Так распространяются черви через USB:
//! настоящие файлы прячутся в скрытую папку, а рядом кладётся ярлык с тем
//! же именем, который запускает вредонос и открывает папку. Читается
//! только корень диска, ничего не запускается и не меняется.

use smoky_core::snapshot::{AutorunInf, DriveShortcut, RemovableDrive};

/// Сколько записей корня просматриваем.
const MAX_ENTRIES: usize = 2000;

const EXECUTABLE: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "ps1", "dll", "cpl", "msi", "jar",
];

/// Служебные папки, которые Windows и macOS скрывают сами.
const SYSTEM_HIDDEN: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    "recycled",
    ".trashes",
    ".spotlight-v100",
    ".fseventsd",
    ".temporaryitems",
    "autorun.inf",
    "desktop.ini",
    "thumbs.db",
];

/// Разбор `autorun.inf`: команды `open`/`shellexecute`, пункты меню
/// `shell\…\command` и значок. Другие секции не интересны.
pub fn parse_autorun(text: &str) -> AutorunInf {
    let mut inf = AutorunInf::default();
    let mut in_autorun = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with(';') || line.is_empty() {
            continue;
        }
        if let Some(section) = line.strip_prefix('[') {
            let name = section.trim_end_matches(']').trim().to_ascii_lowercase();
            // [autorun] и [autorun.amd64] и т.п.
            in_autorun = name == "autorun" || name.starts_with("autorun.");
            continue;
        }
        if !in_autorun {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase().replace('/', "\\");
        let v = v.trim().to_string();
        if v.is_empty() {
            continue;
        }
        if key == "open" || key == "shellexecute" {
            inf.commands.push(v);
        } else if key.starts_with("shell\\") && key.ends_with("\\command") {
            inf.shell_commands.push(v);
        } else if key == "icon" {
            inf.icon = v;
        }
    }
    inf
}

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Содержимое корня по списку `(имя, скрытый, папка)`: что из него
/// попадёт в снимок. Чтение ярлыков и `autorun.inf` — через `read`.
pub fn inspect_root(
    root: &str,
    entries: &[(String, bool, bool)],
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> RemovableDrive {
    let mut d = RemovableDrive {
        root: root.to_string(),
        ..Default::default()
    };
    for (name, hidden, is_dir) in entries.iter().take(MAX_ENTRIES) {
        let lower = name.to_ascii_lowercase();
        if lower == "autorun.inf" && !is_dir {
            if let Some(b) = read(name) {
                let text = String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]);
                d.autorun = Some(parse_autorun(&text));
            }
        }
        if *hidden && !SYSTEM_HIDDEN.contains(&lower.as_str()) {
            d.hidden.push(name.clone());
        }
        if *is_dir {
            continue;
        }
        let ext = extension(&lower);
        if ext == "lnk" {
            let link = read(name).and_then(|b| smoky_core::lnk::parse(&b));
            d.shortcuts.push(DriveShortcut {
                name: name.clone(),
                link,
            });
        } else if EXECUTABLE.contains(&ext.as_str()) {
            d.executables.push(name.clone());
        }
    }
    d
}

#[cfg(windows)]
pub fn collect() -> Vec<RemovableDrive> {
    use std::os::windows::fs::MetadataExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    const DRIVE_REMOVABLE: u32 = 2;
    const HIDDEN: u32 = 0x2;
    const SYSTEM: u32 = 0x4;

    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    // A: и B: — дисководы: обращение к пустому может надолго зависнуть
    for i in 2..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
        if unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) } != DRIVE_REMOVABLE {
            continue;
        }
        let mut label = [0u16; 261];
        let label = if unsafe {
            GetVolumeInformationW(
                PCWSTR(wide.as_ptr()),
                Some(&mut label),
                None,
                None,
                None,
                None,
            )
        }
        .is_ok()
        {
            let end = label.iter().position(|&c| c == 0).unwrap_or(label.len());
            String::from_utf16_lossy(&label[..end])
        } else {
            String::new()
        };
        let entries = match std::fs::read_dir(&root) {
            Ok(rd) => rd
                .flatten()
                .take(MAX_ENTRIES)
                .filter_map(|e| {
                    let meta = e.metadata().ok()?;
                    let attrs = meta.file_attributes();
                    Some((
                        e.file_name().to_string_lossy().into_owned(),
                        attrs & (HIDDEN | SYSTEM) != 0,
                        meta.is_dir(),
                    ))
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                out.push(RemovableDrive {
                    root,
                    label,
                    error: e.to_string(),
                    ..Default::default()
                });
                continue;
            }
        };
        let read = |name: &str| -> Option<Vec<u8>> {
            let path = format!("{root}{name}");
            let meta = std::fs::metadata(&path).ok()?;
            if meta.len() > 1024 * 1024 {
                return None;
            }
            std::fs::read(path).ok()
        };
        let mut d = inspect_root(&root, &entries, &read);
        d.label = label;
        out.push(d);
    }
    out
}

#[cfg(not(windows))]
pub fn collect() -> Vec<RemovableDrive> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autorun_inf() {
        let inf = parse_autorun(
            "; comment\r\n[AutoRun]\r\nopen=setup.exe /x\r\nicon=a.ico\r\nshell\\open\\command=evil.exe\r\nshell/explore/Command = evil.exe\r\n[Other]\r\nopen=ignored.exe\r\n",
        );
        assert_eq!(inf.commands, vec!["setup.exe /x"]);
        assert_eq!(inf.shell_commands, vec!["evil.exe", "evil.exe"]);
        assert_eq!(inf.icon, "a.ico");
        let empty = parse_autorun("[autorun]\nlabel=My USB\nicon=x.ico\n");
        assert!(empty.commands.is_empty() && empty.shell_commands.is_empty());
    }

    #[test]
    fn root_contents() {
        let entries = vec![
            ("System Volume Information".to_string(), true, true),
            ("\u{a0}".to_string(), true, true),
            ("Docs.lnk".to_string(), false, false),
            ("setup.exe".to_string(), false, false),
            ("photo.jpg".to_string(), false, false),
            ("autorun.inf".to_string(), true, false),
        ];
        let read = |name: &str| -> Option<Vec<u8>> {
            (name == "autorun.inf").then(|| b"[autorun]\nopen=x.exe\n".to_vec())
        };
        let d = inspect_root("E:\\", &entries, &read);
        assert_eq!(d.hidden, vec!["\u{a0}"]);
        assert_eq!(d.executables, vec!["setup.exe"]);
        assert_eq!(d.shortcuts.len(), 1);
        assert!(d.shortcuts[0].link.is_none());
        assert_eq!(d.autorun.unwrap().commands, vec!["x.exe"]);
    }
}
