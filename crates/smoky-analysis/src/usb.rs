//! Съёмные диски (T1091): `autorun.inf` с командой запуска и ярлыки-черви
//! в корне флешки. Типичный червь прячет файлы пользователя в скрытую
//! папку, а в корень кладёт ярлык, который запускает `cmd`/`wscript`/
//! `rundll32` с файлом из этой папки и заодно открывает её, чтобы
//! пользователь ничего не заметил.

use crate::checks::{runs_lolbin, suspicious_link};
use serde::Serialize;
use smoky_core::snapshot::{DriveShortcut, RemovableDrive, SystemSnapshot};
use smoky_core::{Finding, Rules, Severity};

pub const CAT: &str = "Removable Drives";

fn mitre(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

/// Команда ссылается на скрытую запись корня: `E:\<скрытое>` или
/// `.\<скрытое>` как отдельный элемент пути.
fn refs_hidden(command: &str, drive: &RemovableDrive) -> bool {
    let cmd = command.to_lowercase();
    let root = drive.root.to_lowercase();
    drive.hidden.iter().any(|h| {
        let h = h.to_lowercase();
        [format!("{root}{h}"), format!(".\\{h}")].iter().any(|p| {
            cmd.match_indices(p.as_str()).any(|(i, _)| {
                // Совпадение должно быть целым элементом пути: «E:\a» не
                // должно находить «E:\abc»
                let next = cmd[i + p.len()..].chars().next();
                matches!(next, None | Some('\\' | '"' | ' ' | ',' | '|'))
            })
        })
    })
}

#[derive(Serialize)]
struct BadShortcut<'a> {
    drive: &'a str,
    shortcut: &'a DriveShortcut,
    /// Запускает файл из скрытой папки или скрытый файл корня.
    runs_hidden: bool,
}

/// Находки по подключённым съёмным дискам.
pub fn removable(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    let drives = &snapshot.removable;
    let mut out = Vec::new();

    let autoruns: Vec<_> = drives
        .iter()
        .filter(|d| {
            d.autorun
                .as_ref()
                .is_some_and(|a| !a.commands.is_empty() || !a.shell_commands.is_empty())
        })
        .collect();
    if !autoruns.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "autorun.inf on a removable drive launches a program ({})",
                    autoruns.len()
                ),
            )
            .with_mitre(mitre(&["T1091"]))
            .with_data(&autoruns),
        );
    }

    let mut bad: Vec<BadShortcut> = Vec::new();
    for d in drives {
        for s in &d.shortcuts {
            let Some(l) = &s.link else { continue };
            let cmd = format!("{} {}", l.command_line(), l.relative_path);
            let lolbin = runs_lolbin(&l.target, rules);
            let hidden = refs_hidden(&cmd, d);
            if lolbin || hidden || suspicious_link(&cmd, snapshot, rules) {
                bad.push(BadShortcut {
                    drive: &d.root,
                    shortcut: s,
                    runs_hidden: hidden,
                });
            }
        }
    }
    if !bad.is_empty() {
        // Ярлык запускает посредника с файлом из скрытой папки — почерк
        // червя, у обычной флешки так не бывает
        let worm = bad.iter().any(|b| {
            b.runs_hidden
                && b.shortcut
                    .link
                    .as_ref()
                    .is_some_and(|l| runs_lolbin(&l.target, rules))
        });
        let (severity, message) = if worm {
            (
                Severity::Alert,
                "USB worm pattern: a shortcut on a removable drive runs a program from a hidden folder",
            )
        } else {
            (
                Severity::Warn,
                "Shortcuts on a removable drive run system tools or hidden files",
            )
        };
        out.push(
            Finding::new(CAT, severity, format!("{message} ({})", bad.len()))
                .with_mitre(mitre(&["T1091", "T1204.002", "T1564.001"]))
                .with_data(&bad),
        );
    }

    if !drives.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!("Removable drives checked ({})", drives.len()),
            )
            .with_data(drives),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::lnk::Shortcut;
    use smoky_core::snapshot::AutorunInf;

    fn shortcut(name: &str, target: &str, args: &str) -> DriveShortcut {
        DriveShortcut {
            name: name.into(),
            link: Some(Shortcut {
                target: target.into(),
                arguments: args.into(),
                show_command: 7,
                ..Default::default()
            }),
        }
    }

    fn drive() -> RemovableDrive {
        RemovableDrive {
            root: "E:\\".into(),
            hidden: vec!["\u{a0}".into(), "abc".into()],
            ..Default::default()
        }
    }

    fn analyze(d: RemovableDrive) -> Vec<Finding> {
        let s = SystemSnapshot {
            removable: vec![d],
            ..Default::default()
        };
        removable(&s, &Rules::builtin())
    }

    #[test]
    fn worm_shortcut() {
        let mut d = drive();
        d.shortcuts = vec![shortcut(
            "MyUSB.lnk",
            r"C:\Windows\System32\cmd.exe",
            "/c start \"\" \"E:\\\u{a0}\\x.vbs\" & explorer \"E:\\\u{a0}\"",
        )];
        let f = analyze(d);
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].message.contains("USB worm"));
    }

    #[test]
    fn lolbin_without_hidden_is_warn() {
        let mut d = drive();
        d.shortcuts = vec![shortcut(
            "Docs.lnk",
            r"C:\Windows\System32\rundll32.exe",
            r"E:\docs\x.dll,Start",
        )];
        let f = analyze(d);
        assert_eq!(f[0].severity, Severity::Warn);
    }

    #[test]
    fn ordinary_drive() {
        let mut d = drive();
        d.shortcuts = vec![
            shortcut("Report.lnk", r"E:\Reports\report.docx", ""),
            // «abc» скрыта, но «E:\abcdef» — другая папка
            shortcut("Photos.lnk", r"E:\abcdef\photo.jpg", ""),
        ];
        d.autorun = Some(AutorunInf {
            icon: "drive.ico".into(),
            ..Default::default()
        });
        d.executables = vec!["setup.exe".into()];
        let f = analyze(d);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
    }

    #[test]
    fn autorun_command() {
        let mut d = drive();
        d.autorun = Some(AutorunInf {
            commands: vec!["run.exe".into()],
            ..Default::default()
        });
        let f = analyze(d);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("autorun.inf"));
    }

    #[test]
    fn hidden_file_shortcut() {
        let mut d = drive();
        d.shortcuts = vec![shortcut("abc.lnk", r"E:\abc", "")];
        let f = analyze(d);
        assert_eq!(f[0].severity, Severity::Warn);
    }
}
