//! Подмена DLL (DLL sideloading, T1574.002): доверенная подписанная
//! программа из Windows или Program Files грузит неподписанную DLL из
//! папки, куда может писать пользователь. Так вредонос прячется за чужой
//! подписью. Идея — Glassbox Antivirus Scanner, реализация своя.

use crate::{winpath, FileInspector};
use serde::Serialize;
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Severity};
use std::collections::HashMap;

pub const CAT: &str = "DLL Sideloading";

#[derive(Debug, Serialize)]
struct Hit {
    process: String,
    pid: u32,
    exe: String,
    dll: String,
}

/// Папка, куда может писать обычный пользователь: профили пользователей,
/// `Windows\Temp` и корень ProgramData.
fn user_writable(path: &str, system_root: &str) -> bool {
    let p = winpath::normalize(path);
    let sr = winpath::normalize(system_root);
    let drive = sr.get(..2).unwrap_or("c:");
    let parent = p.rsplit_once('\\').map_or("", |(d, _)| d);
    p.contains(r"\users\")
        || (!sr.is_empty() && p.starts_with(&format!(r"{sr}\temp\")))
        || parent == format!(r"{drive}\programdata")
}

pub fn check(s: &SystemSnapshot, files: &dyn FileInspector) -> Vec<Finding> {
    let env = &s.env;
    let by_pid: HashMap<u32, _> = s.processes.iter().map(|p| (p.pid, p)).collect();
    let mut hits = Vec::new();
    for m in &s.modules {
        if !user_writable(&m.path, &env.system_root) {
            continue;
        }
        let Some(p) = by_pid.get(&m.pid) else {
            continue;
        };
        let Some(exe) = p.exe.as_deref() else {
            continue;
        };
        // DLL рядом с программой из папки пользователя — так работают
        // приложения, установленные для одного пользователя (Electron и
        // другие); саму программу проверяют остальные проверки
        if !winpath::is_protected_install_dir(exe, &env.system_root, &env.program_files)
            || !files.signature(exe).trusted
            || files.signature(&m.path).trusted
        {
            continue;
        }
        hits.push(Hit {
            process: p.name.clone(),
            pid: p.pid,
            exe: exe.to_string(),
            dll: m.path.clone(),
        });
    }
    if hits.is_empty() {
        return Vec::new();
    }
    vec![Finding::new(
        CAT,
        Severity::Warn,
        format!(
            "Signed programs load unsigned DLLs from user-writable folders ({})",
            hits.len()
        ),
    )
    .with_mitre(vec!["T1574.002".into()])
    .with_data(&hits)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{EnvPaths, LoadedModule, ProcessInfo, SignatureInfo};

    /// Подписаны exe из Windows и Program Files и DLL с «signed» в имени.
    struct Files;
    impl FileInspector for Files {
        fn signature(&self, path: &str) -> SignatureInfo {
            let p = path.to_lowercase();
            let trusted = p.contains("signed") || !p.contains(r"\users\");
            SignatureInfo {
                status: if trusted { "Valid" } else { "NotSigned" }.into(),
                signer: String::new(),
                trusted,
                ..Default::default()
            }
        }
        fn sha256(&self, _path: &str) -> Option<String> {
            None
        }
    }

    fn snap(procs: &[(u32, &str)], modules: &[(u32, &str)]) -> SystemSnapshot {
        SystemSnapshot {
            env: EnvPaths {
                system_root: r"C:\Windows".into(),
                program_files: r"C:\Program Files".into(),
                temp_roots: vec![],
            },
            processes: procs
                .iter()
                .map(|(pid, exe)| ProcessInfo {
                    pid: *pid,
                    name: exe.rsplit('\\').next().unwrap().into(),
                    exe: Some(exe.to_string()),
                    ..Default::default()
                })
                .collect(),
            modules: modules
                .iter()
                .map(|(pid, path)| LoadedModule {
                    pid: *pid,
                    path: path.to_string(),
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn trusted_host_with_user_dll_is_warn() {
        let s = snap(
            &[
                (10, r"C:\Windows\System32\rundll32.exe"),
                (20, r"C:\Users\u\AppData\Local\App\app.exe"),
                (30, r"C:\Program Files\Vendor\tool.exe"),
            ],
            &[
                (10, r"C:\Users\u\AppData\Local\Temp\evil.dll"),
                // Приложение для одного пользователя со своими DLL
                (20, r"C:\Users\u\AppData\Local\App\ffmpeg.dll"),
                // Подписанная DLL из профиля
                (30, r"C:\Users\u\AppData\Local\Vendor\signed.dll"),
                // Не из папки пользователя
                (30, r"D:\Tools\helper.dll"),
            ],
        );
        let f = check(&s, &Files);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("(1)"));
        let data = serde_json::to_string(&f[0].data).unwrap();
        assert!(data.contains("evil.dll"), "{data}");
    }

    #[test]
    fn user_writable_folders() {
        let w = |p: &str| user_writable(p, r"C:\Windows");
        assert!(w(r"C:\Users\Public\x.dll"));
        assert!(w(r"C:\Windows\Temp\x.dll"));
        assert!(w(r"C:\ProgramData\x.dll"));
        assert!(!w(r"C:\ProgramData\Vendor\x.dll"));
        assert!(!w(r"C:\Windows\System32\x.dll"));
    }
}
