//! Сверка запущенных программ и целей автозапуска с офлайн-списком
//! SHA-256 MalwareBazaar. Без сети: список скачивается вместе с
//! индикаторами (`smoky-cli update-ioc`).

use crate::FileInspector;
use serde::Serialize;
use smoky_core::hashdb::HashDb;
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Severity};
use std::collections::BTreeMap;

pub const CAT: &str = "Threat Intel";
/// Больше — не хэшируем: образцы такого размера редки, а чтение долгое.
const MAX_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Serialize)]
struct Hit {
    path: String,
    sha256: String,
    /// Где встретился файл: «process smth.exe (PID 1)», «Service X».
    seen_as: Vec<String>,
    link: String,
}

/// Хэши exe запущенных процессов и программ автозапуска против списка.
/// Нет списка — `db` пустой, проверка молчит (о нём скажет обновление).
pub fn check(
    snapshot: &SystemSnapshot,
    files: &dyn FileInspector,
    db: Option<&HashDb>,
) -> Vec<Finding> {
    let Some(db) = db else {
        return Vec::new();
    };
    // Путь (в нижнем регистре) → как он встретился
    let mut paths: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut add = |path: &str, seen: String| {
        paths
            .entry(path.to_lowercase())
            .or_insert_with(|| (path.to_string(), Vec::new()))
            .1
            .push(seen);
    };
    for p in &snapshot.processes {
        if let Some(exe) = p.exe.as_deref().filter(|e| !e.is_empty()) {
            add(exe, format!("process {} (PID {})", p.name, p.pid));
        }
    }
    for (source, entry, exe) in autostart_files(snapshot) {
        add(&exe, format!("{source} {entry}"));
    }
    let mut hits = Vec::new();
    for (_, (path, seen_as)) in paths {
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_SIZE) {
            continue;
        }
        let Some(sha) = files.sha256(&path).map(|h| h.to_lowercase()) else {
            continue;
        };
        if db.contains(&sha) {
            hits.push(Hit {
                link: format!("https://bazaar.abuse.ch/sample/{sha}/"),
                path,
                sha256: sha,
                seen_as,
            });
        }
    }
    hits.into_iter()
        .map(|h| {
            Finding::new(
                CAT,
                Severity::Alert,
                format!(
                    "Known malware sample (MalwareBazaar): {} — {}",
                    h.path,
                    h.seen_as.join(", ")
                ),
            )
            .with_mitre(vec!["T1204.002".into()])
            .with_data(&h)
        })
        .collect()
}

/// Запущенные программы и автозапуск, подписанные сертификатом из
/// блок-листа abuse.ch. WARN, не ALERT: украденным сертификатом подписаны
/// и настоящие программы его владельца. Системные каталоги автозапуска не
/// смотрим: там подписи Microsoft, а проверка каждой стоит времени.
pub fn blocklisted_certs(snapshot: &SystemSnapshot, files: &dyn FileInspector) -> Vec<Finding> {
    #[derive(Serialize)]
    struct Item {
        path: String,
        signer: String,
        cert_sha256: String,
        malware: String,
        seen_as: Vec<String>,
    }
    let mut paths: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut add = |path: &str, seen: String| {
        paths
            .entry(path.to_lowercase())
            .or_insert_with(|| (path.to_string(), Vec::new()))
            .1
            .push(seen);
    };
    for p in &snapshot.processes {
        if let Some(exe) = p.exe.as_deref().filter(|e| !e.is_empty()) {
            add(exe, format!("process {} (PID {})", p.name, p.pid));
        }
    }
    for (source, entry, exe) in autostart_files(snapshot) {
        if !crate::winpath::is_in_system_dirs(&exe, &snapshot.env.system_root) {
            add(&exe, format!("{source} {entry}"));
        }
    }
    let items: Vec<Item> = paths
        .into_values()
        .filter_map(|(path, seen_as)| {
            let s = files.signature(&path);
            let malware = s.blocklisted?;
            Some(Item {
                path,
                signer: s.signer,
                cert_sha256: s.cert_sha256,
                malware,
                seen_as,
            })
        })
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    let names: Vec<&str> = items
        .iter()
        .map(|i| i.path.rsplit('\\').next().unwrap_or(&i.path))
        .collect();
    vec![Finding::new(
        CAT,
        Severity::Warn,
        format!(
            "Programs signed with a certificate that was used to sign malware (abuse.ch blocklist): {}",
            names.join(", ")
        ),
    )
    .with_mitre(vec!["T1553.002".into()])
    .with_data(&items)]
}

/// Программы автозапуска и файлы малоизвестных точек.
fn autostart_files(snapshot: &SystemSnapshot) -> Vec<(&'static str, String, String)> {
    let mut all = crate::checks::autorun_exes(snapshot);
    all.extend(crate::autostart::files(snapshot));
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{ProcessInfo, SignatureInfo};

    struct Hashes;
    impl FileInspector for Hashes {
        fn signature(&self, _path: &str) -> SignatureInfo {
            SignatureInfo {
                status: "NotSigned".into(),
                signer: String::new(),
                trusted: false,
                ..Default::default()
            }
        }
        fn sha256(&self, path: &str) -> Option<String> {
            // Как у Get-FileHash: верхний регистр
            Some(
                if path.ends_with("evil.exe") {
                    "AB"
                } else {
                    "CD"
                }
                .repeat(32),
            )
        }
    }

    #[test]
    fn blocklisted_certificate_is_warn() {
        struct Certs;
        impl FileInspector for Certs {
            fn signature(&self, path: &str) -> SignatureInfo {
                let bad = path.ends_with("stolen.exe");
                SignatureInfo {
                    status: "Valid".into(),
                    signer: "CN=Some Ltd".into(),
                    trusted: !bad,
                    blocklisted: bad.then(|| "Lumma".into()),
                    ..Default::default()
                }
            }
            fn sha256(&self, _: &str) -> Option<String> {
                None
            }
        }
        let mut s = SystemSnapshot::default();
        for (pid, exe) in [(1, r"C:\App\stolen.exe"), (2, r"C:\App\ok.exe")] {
            s.processes.push(ProcessInfo {
                pid,
                name: exe.rsplit('\\').next().unwrap().into(),
                exe: Some(exe.into()),
                ..Default::default()
            });
        }
        let f = blocklisted_certs(&s, &Certs);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.ends_with(": stolen.exe"), "{}", f[0].message);
        s.processes.remove(0);
        assert!(blocklisted_certs(&s, &Certs).is_empty());
    }

    #[test]
    fn known_process_exe_is_alert() {
        let dir = std::env::temp_dir().join(format!("smoky-known-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mb.bin");
        std::fs::write(
            &path,
            smoky_core::hashdb::encode(&smoky_core::hashdb::parse_list(&"ab".repeat(32))),
        )
        .unwrap();
        let db = HashDb::open(&path).unwrap();
        let mut s = SystemSnapshot::default();
        for (pid, exe) in [
            (1, r"C:\Users\u\evil.exe"),
            (2, r"C:\Users\u\EVIL.exe"),
            (3, r"C:\ok.exe"),
        ] {
            s.processes.push(ProcessInfo {
                pid,
                name: exe.rsplit('\\').next().unwrap().into(),
                exe: Some(exe.into()),
                ..Default::default()
            });
        }
        let f = check(&s, &Hashes, Some(&db));
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(
            f[0].message.contains("PID 1") && f[0].message.contains("PID 2"),
            "{}",
            f[0].message
        );
        assert!(check(&s, &Hashes, None).is_empty());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
