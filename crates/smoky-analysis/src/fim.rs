//! Контроль целостности файлов (FIM, как в Wazuh): хэши важных файлов
//! сравниваются с прошлым триажем.
//!
//! Снимок хэшей собирает `smoky-collectors`, хранит вызывающий
//! (`scans\fim.json`). Здесь — только сравнение и оценка.

use crate::FileInspector;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use smoky_core::rules::FimRules;
use smoky_core::{Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};

const CAT: &str = "File Integrity";

/// Состояние одного файла. Пустой `sha256` — файл не удалось прочитать
/// (занят системой); такие не сравниваем.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileState {
    pub sha256: String,
    pub size: u64,
}

/// Хэши всех отслеживаемых файлов на момент триажа.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FimState {
    pub created: Option<DateTime<Local>>,
    pub files: BTreeMap<String, FileState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Modified,
    Removed,
}

/// Изменение файла — то, что попадает в `data` находки.
#[derive(Debug, Clone, Serialize)]
pub struct FileChange {
    pub path: String,
    pub change: ChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_sha256: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_lowercase()
}

fn ext(path: &str) -> String {
    let name = file_name(path);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default()
}

/// Изменённый файл без доверенной подписи: уровень, сообщение, техника.
fn judge(c: &FileChange, rules: &FimRules) -> (Severity, String, Vec<String>) {
    let name = file_name(&c.path);
    let lower = c.path.to_lowercase();
    let what = match c.change {
        ChangeKind::Added => "added",
        _ => "modified",
    };
    let sig = match c.signature.as_str() {
        "" | "NotSigned" => "not signed".to_string(),
        s => format!("signature: {s}"),
    };
    if rules
        .accessibility
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&name))
    {
        return (
            Severity::Alert,
            format!(
                "Accessibility program {what}, {sig}: {} — classic logon-screen backdoor",
                c.path
            ),
            vec!["T1546.008".into()],
        );
    }
    match ext(&c.path).as_str() {
        "sys" => (
            Severity::Alert,
            format!("Driver {what}, {sig}: {}", c.path),
            vec!["T1014".into(), "T1543.003".into()],
        ),
        "exe" | "dll" => (
            Severity::Alert,
            format!("System binary {what}, {sig}: {}", c.path),
            vec![],
        ),
        _ if name == "hosts" => (
            Severity::Warn,
            format!(
                "hosts file {what}: {} — check for redirected domains",
                c.path
            ),
            vec![],
        ),
        _ if name.starts_with("profile") && name.ends_with(".ps1") => (
            Severity::Warn,
            format!("PowerShell profile {what}: {}", c.path),
            vec!["T1546.013".into()],
        ),
        _ if lower.contains(r"\grouppolicy\") => (
            Severity::Warn,
            format!("Group Policy script {what}: {}", c.path),
            vec!["T1037".into()],
        ),
        _ => (
            Severity::Warn,
            format!("Protected file {what}: {}", c.path),
            vec![],
        ),
    }
}

fn is_accessibility(path: &str, rules: &FimRules) -> bool {
    let name = file_name(path);
    rules
        .accessibility
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&name))
}

/// Программы, которыми подменяют специальные возможности.
const BACKDOOR_SHELLS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "explorer.exe",
    "taskmgr.exe",
    "conhost.exe",
];

/// Изменённая программа специальных возможностей: совпадение хэша с
/// cmd.exe/powershell.exe из того же каталога — ALERT («бэкдор»), без
/// подписи — ALERT, с подписью — WARN: обновление Windows тоже меняет
/// sethc.exe, но проверить это стоит руками.
fn judge_accessibility(c: &FileChange, trusted: bool, files: &dyn FileInspector) -> Finding {
    let dir = c
        .path
        .rsplit_once(['\\', '/'])
        .map(|(d, _)| d)
        .unwrap_or_default();
    let twin = c
        .new_sha256
        .as_deref()
        .filter(|h| !h.is_empty())
        .and_then(|h| {
            BACKDOOR_SHELLS.iter().find(|shell| {
                files
                    .sha256(&format!("{dir}\\{shell}"))
                    .is_some_and(|x| x.eq_ignore_ascii_case(h))
            })
        });
    let what = match c.change {
        ChangeKind::Added => "added",
        _ => "modified",
    };
    let (severity, message) = match (twin, trusted) {
        (Some(shell), _) => (
            Severity::Alert,
            format!(
                "Accessibility program replaced with a copy of {shell}: {} — logon-screen backdoor",
                c.path
            ),
        ),
        (None, false) => (
            Severity::Alert,
            format!(
                "Accessibility program {what}, not trusted: {} — classic logon-screen backdoor",
                c.path
            ),
        ),
        (None, true) => (
            Severity::Warn,
            format!(
                "Accessibility program {what} with a valid signature: {} — verify it is a Windows update",
                c.path
            ),
        ),
    };
    Finding::new(CAT, severity, message)
        .with_mitre(vec!["T1546.008".into()])
        .with_data(c)
}

/// Сравнить хэши с прошлым запуском. `previous = None` — первый запуск.
pub fn diff(
    previous: Option<&FimState>,
    current: &FimState,
    rules: &FimRules,
    files: &dyn FileInspector,
) -> Vec<Finding> {
    let total = current.files.len();
    let Some(old) = previous else {
        return vec![Finding::new(
            CAT,
            Severity::Info,
            format!("File integrity baseline created: {total} file(s) hashed"),
        )];
    };
    let when = old
        .created
        .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "unknown date".into());

    let paths: BTreeSet<&String> = old.files.keys().chain(current.files.keys()).collect();
    let mut changes = Vec::new();
    let mut unreadable = Vec::new();
    for path in paths {
        let (before, now) = (old.files.get(path), current.files.get(path));
        // Был читаемым, стал нечитаемым: изменение не проверить — это
        // само по себе стоит показать (файл могли заблокировать нарочно)
        if let (Some(b), Some(n)) = (before, now) {
            if !b.sha256.is_empty() && n.sha256.is_empty() {
                unreadable.push(path.clone());
                continue;
            }
        }
        let change = match (before, now) {
            (None, Some(n)) if !n.sha256.is_empty() => ChangeKind::Added,
            (Some(b), None) if !b.sha256.is_empty() => ChangeKind::Removed,
            (Some(b), Some(n))
                if !b.sha256.is_empty() && !n.sha256.is_empty() && b.sha256 != n.sha256 =>
            {
                ChangeKind::Modified
            }
            _ => continue,
        };
        changes.push(FileChange {
            path: path.clone(),
            change,
            old_sha256: before.map(|b| b.sha256.clone()),
            new_sha256: now.map(|n| n.sha256.clone()),
            signer: String::new(),
            signature: String::new(),
        });
    }

    if changes.is_empty() && unreadable.is_empty() {
        return vec![Finding::new(
            CAT,
            Severity::Info,
            format!("No changes in {total} protected file(s) since last scan ({when})"),
        )];
    }

    let mut out = Vec::new();
    let mut trusted = Vec::new();
    let mut removed = Vec::new();
    for mut c in changes {
        if c.change == ChangeKind::Removed {
            removed.push(c);
            continue;
        }
        let sig = files.signature(&c.path);
        c.signer = sig.signer.clone();
        c.signature = sig.status.clone();
        // Программы экрана входа (sethc, utilman…) подписью не оправдываются:
        // копия cmd.exe поверх sethc.exe подписана Microsoft
        if is_accessibility(&c.path, rules) {
            out.push(judge_accessibility(&c, sig.trusted, files));
            continue;
        }
        if sig.trusted {
            trusted.push(c);
            continue;
        }
        let (severity, message, mitre) = judge(&c, rules);
        out.push(
            Finding::new(CAT, severity, message)
                .with_mitre(mitre)
                .with_data(&c),
        );
    }
    if !trusted.is_empty() {
        let mut signers: Vec<&str> = trusted.iter().map(|c| c.signer.as_str()).collect();
        signers.sort_unstable();
        signers.dedup();
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!(
                    "{} protected file(s) changed since {when}, all with a trusted signature ({}) — usually an update",
                    trusted.len(),
                    signers.join(", ")
                ),
            )
            .with_data(&trusted),
        );
    }
    if !unreadable.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "{} protected file(s) became unreadable since {when} — changes cannot be verified",
                    unreadable.len()
                ),
            )
            .with_data(&unreadable),
        );
    }
    if !removed.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!("{} protected file(s) removed since {when}", removed.len()),
            )
            .with_data(&removed),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::SignatureInfo;

    struct Sig;
    impl FileInspector for Sig {
        fn signature(&self, path: &str) -> SignatureInfo {
            let trusted = path.contains("signed");
            SignatureInfo {
                status: if trusted { "Valid" } else { "NotSigned" }.into(),
                signer: if trusted { "Microsoft Windows" } else { "" }.into(),
                trusted,
                ..Default::default()
            }
        }
        fn sha256(&self, _: &str) -> Option<String> {
            None
        }
    }

    fn rules() -> FimRules {
        FimRules {
            accessibility: vec!["sethc.exe".into()],
            ..Default::default()
        }
    }

    fn state(files: &[(&str, &str)]) -> FimState {
        FimState {
            created: Some(Local::now()),
            files: files
                .iter()
                .map(|(p, h)| {
                    (
                        p.to_string(),
                        FileState {
                            sha256: h.to_string(),
                            size: 1,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn first_run_and_no_changes() {
        let s = state(&[(r"C:\W\hosts", "A")]);
        let f = diff(None, &s, &rules(), &Sig);
        assert!(f[0].message.contains("baseline created: 1"));
        let f = diff(Some(&s), &s, &rules(), &Sig);
        assert_eq!(f.len(), 1);
        assert!(f[0].message.starts_with("No changes in 1"));
    }

    #[test]
    fn replaced_sethc_is_alert_signed_update_is_info() {
        let old = state(&[
            (r"C:\W\System32\sethc.exe", "A"),
            (r"C:\W\System32\signed\ntdll.dll", "B"),
            (r"C:\W\System32\drivers\etc\hosts", "C"),
            (r"C:\W\System32\gone.dll", "D"),
        ]);
        let new = state(&[
            (r"C:\W\System32\sethc.exe", "X"),
            (r"C:\W\System32\signed\ntdll.dll", "Y"),
            (r"C:\W\System32\drivers\etc\hosts", "Z"),
            (r"C:\W\System32\drivers\evil.sys", "E"),
        ]);
        let f = diff(Some(&old), &new, &rules(), &Sig);
        let sethc = f.iter().find(|f| f.message.contains("sethc")).unwrap();
        assert_eq!(sethc.severity, Severity::Alert);
        assert_eq!(sethc.mitre, vec!["T1546.008"]);
        let drv = f.iter().find(|f| f.message.contains("evil.sys")).unwrap();
        assert_eq!(drv.severity, Severity::Alert);
        assert!(drv.message.starts_with("Driver added"));
        let hosts = f.iter().find(|f| f.message.contains("hosts")).unwrap();
        assert_eq!(hosts.severity, Severity::Warn);
        assert!(f
            .iter()
            .any(|f| f.severity == Severity::Info && f.message.contains("trusted signature")));
        assert!(f
            .iter()
            .any(|f| f.message.contains("1 protected file(s) removed")));
    }

    #[test]
    fn unreadable_files_not_compared() {
        let old = state(&[(r"C:\W\System32\lsass.exe", "")]);
        let new = state(&[(r"C:\W\System32\lsass.exe", "A")]);
        let f = diff(Some(&old), &new, &rules(), &Sig);
        assert!(f[0].message.starts_with("No changes"));
    }

    struct CmdTwin;
    impl FileInspector for CmdTwin {
        fn signature(&self, _: &str) -> SignatureInfo {
            SignatureInfo {
                status: "Valid".into(),
                signer: "Microsoft Windows".into(),
                trusted: true,
                ..Default::default()
            }
        }
        fn sha256(&self, path: &str) -> Option<String> {
            path.ends_with("cmd.exe").then(|| "CMD".into())
        }
    }

    #[test]
    fn signed_sethc_equal_to_cmd_is_alert() {
        let old = state(&[(r"C:\W\System32\sethc.exe", "A")]);
        let new = state(&[(r"C:\W\System32\sethc.exe", "cmd")]);
        let f = diff(Some(&old), &new, &rules(), &CmdTwin);
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].message.contains("copy of cmd.exe"));
        // Подписанный и не совпадающий с оболочками — WARN, не INFO
        let new = state(&[(r"C:\W\System32\sethc.exe", "B")]);
        let f = diff(Some(&old), &new, &rules(), &CmdTwin);
        assert_eq!(f[0].severity, Severity::Warn);
    }

    #[test]
    fn file_that_became_unreadable_is_reported() {
        let old = state(&[(r"C:\W\System32\x.dll", "A")]);
        let new = state(&[(r"C:\W\System32\x.dll", "")]);
        let f = diff(Some(&old), &new, &rules(), &Sig);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("became unreadable"));
    }
}
