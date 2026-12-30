//! Отчёты на диске: `scans\<Вид>_<дата_время>\scan.json`.

use crate::{AppError, Result};
use chrono::{DateTime, Local};
use serde::Serialize;
use sha2::{Digest, Sha256};
use smoky_core::{Finding, Report, Severity};
use smoky_scanner::store::guard;
use smoky_scanner::QuarantineEntry;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Триаж системы.
    Triage,
    /// Проверка файлов.
    FileScan,
    /// Проверка файлов журналов `.evtx` правилами Sigma.
    LogScan,
}

impl Kind {
    pub fn prefix(self) -> &'static str {
        match self {
            Kind::Triage => "IR_Scan_",
            Kind::FileScan => "File_Scan_",
            Kind::LogScan => "Log_Scan_",
        }
    }

    fn from_dir(name: &str) -> Option<Self> {
        [Kind::Triage, Kind::FileScan, Kind::LogScan]
            .into_iter()
            .find(|k| name.starts_with(k.prefix()))
    }
}

/// Краткая сводка рядом с отчётом: список отчётов читает её, а не весь
/// `scan.json` (отчёт триажа — мегабайты JSON).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
struct Summary {
    started: DateTime<Local>,
    #[serde(default)]
    targets: Vec<String>,
    alerts: usize,
    warns: usize,
    infos: usize,
    /// Проверку отменили.
    #[serde(default)]
    cancelled: bool,
    /// Проверено не всё (в том числе отмена).
    #[serde(default)]
    incomplete: bool,
    /// Сколько из `warns` — сбои ClamAV: о них говорит `incomplete`.
    #[serde(default)]
    failures: usize,
    /// ALERT и WARN отчёта; `None` — сводка прежней версии.
    #[serde(default)]
    problems: Option<Vec<Problem>>,
}

/// ALERT или WARN в сводке: ключи (хэшами), по которым видно, что
/// пользователь уже доверяет находке или файл уже в карантине.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
struct Problem {
    alert: bool,
    /// Элементы находки; у каждого — ключи, любого из которых достаточно.
    items: Vec<Vec<String>>,
}

/// Ключ в сводке хранится хэшем: ключ элемента — весь его JSON.
fn short(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = hex::encode(Sha256::digest(key.as_bytes()));
    h.truncate(16);
    h
}

fn quarantine_key(path: &str, sha256: &str) -> String {
    format!(
        "quarantine:{}|{}",
        path.to_lowercase(),
        sha256.to_lowercase()
    )
}

impl Problem {
    fn of(f: &Finding) -> Option<Self> {
        if f.severity == Severity::Info {
            return None;
        }
        // Как `splitTrusted` в окне: у групповой находки — каждый элемент
        let items = match f.data.as_array().filter(|a| !a.is_empty()) {
            Some(items) => items
                .iter()
                .map(|i| vec![short(&crate::schedule::item_key(&f.category, i))])
                .collect(),
            None => {
                let mut keys = vec![short(&crate::schedule::trust_key(f))];
                if let (Some(path), Some(sha)) =
                    (f.data["path"].as_str(), f.data["sha256"].as_str())
                {
                    keys.push(short(&quarantine_key(path, sha)));
                }
                vec![keys]
            }
        };
        Some(Self {
            alert: f.severity == Severity::Alert,
            items,
        })
    }

    fn handled(&self, keys: &HashSet<String>) -> bool {
        self.items
            .iter()
            .all(|k| k.iter().any(|k| keys.contains(k)))
    }
}

/// Сбой ClamAV; у отчётов прежних версий он в категории «File Scan».
fn is_clamav_failure(f: &Finding) -> bool {
    f.severity == Severity::Warn
        && matches!(f.category.as_str(), "ClamAV" | "File Scan")
        && f.message.starts_with("ClamAV failed: ")
}

/// Отменена ли проверка и всё ли она проверила. У отчётов прежних версий
/// нет данных о неполноте — тогда по тексту находок.
fn completeness(r: &Report) -> (bool, bool) {
    let mut cancelled = false;
    let mut incomplete = false;
    for f in &r.findings {
        incomplete |= is_clamav_failure(f);
        let msg = f.message.as_str();
        match f.category.as_str() {
            "File Scan" => {
                if f.data["incomplete"].is_object() {
                    incomplete = true;
                    cancelled |= f.data["incomplete"]["cancelled"] == true;
                } else if f.severity == Severity::Info && msg.starts_with("Scanned ") {
                    cancelled |= msg.contains("cancelled, results are incomplete");
                    incomplete |= msg.starts_with("Scanned 0 file");
                }
            }
            // Правила или списки не скачаны
            "Event Logs (Sigma)" | "Threat Intel" | "Memory Scan" | "Memory Tampering"
                if f.severity == Severity::Info && f.data.is_null() =>
            {
                incomplete |= [
                    "not checked",
                    "not scanned",
                    "not downloaded",
                    "n't downloaded",
                ]
                .iter()
                .any(|t| msg.contains(t));
            }
            "Coverage" => {
                incomplete |= f.data.as_array().into_iter().flatten().any(|s| {
                    // Состояние Defender недоступно и с другим антивирусом, а
                    // обновления Windows многие отключают сами
                    s["status"] == "no_access"
                        || (s["status"] == "failed"
                            && s["source"] != "Microsoft Defender"
                            && s["source"] != "Windows Update")
                });
            }
            _ => {}
        }
    }
    (cancelled, cancelled || incomplete)
}

impl Summary {
    fn of(r: &Report) -> Self {
        let (cancelled, incomplete) = completeness(r);
        Self {
            cancelled,
            incomplete,
            failures: r.findings.iter().filter(|f| is_clamav_failure(f)).count(),
            problems: Some(r.findings.iter().filter_map(Problem::of).collect()),
            started: r.started,
            targets: r.targets.clone(),
            alerts: r.count(Severity::Alert),
            warns: r.count(Severity::Warn),
            infos: r.count(Severity::Info),
        }
    }
}

const SUMMARY_FILE: &str = "summary.json";

/// Сохранённый отчёт.
#[derive(Debug, Clone)]
pub struct Saved {
    /// Путь к `scan.json`.
    pub path: PathBuf,
    /// SHA-256 записанных байтов. Считается из памяти, а не по файлу: в
    /// папке пользователя его могли подменить сразу после записи.
    pub sha256: String,
}

/// Записать файл отчёта в только что созданный каталог. С правами
/// администратора `dir` — настоящий путь: стал ссылкой — ошибка.
fn write_new(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    if crate::paths::elevated() {
        guard::write_real(&dir.join(name), data)
    } else {
        smoky_scanner::store::write_atomic(&dir.join(name), data)
    }
}

/// Сохранить отчёт.
pub fn save(scans: &Path, kind: Kind, report: &Report) -> Result<Saved> {
    std::fs::create_dir_all(scans)
        .map_err(|e| AppError::Io(format!("{}: {e}", scans.display())))?;
    let base = format!(
        "{}{}",
        kind.prefix(),
        report.started.format("%Y%m%d_%H%M%S")
    );
    let root = if crate::paths::elevated() {
        guard::real_dir(scans)
    } else {
        scans.to_path_buf()
    };
    // Два запуска в одну секунду — не перезаписываем первый. create_dir, а
    // не проверка exists(): каталог создаётся атомарно, без гонки
    let mut n = 1;
    let id = loop {
        let id = if n == 1 {
            base.clone()
        } else {
            format!("{base}_{n}")
        };
        let dir = root.join(&id);
        match std::fs::create_dir(&dir) {
            Ok(()) => break id,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => n += 1,
            Err(e) => return Err(AppError::Io(format!("{}: {e}", dir.display()))),
        }
    };
    let dir = root.join(&id);
    // Наружу — путь, каким его задали, без `\\?\`
    let path = scans.join(&id).join("scan.json");
    let json = serde_json::to_string_pretty(report).map_err(|e| AppError::Io(e.to_string()))?;
    write_new(&dir, "scan.json", json.as_bytes())
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    if let Ok(sum) = serde_json::to_string(&Summary::of(report)) {
        let _ = write_new(&dir, SUMMARY_FILE, sum.as_bytes());
    }
    Ok(Saved {
        path,
        sha256: hex::encode(Sha256::digest(json.as_bytes())),
    })
}

/// Краткие сведения об отчёте для списка.
#[derive(Debug, Clone, Serialize)]
pub struct ReportEntry {
    /// Имя каталога отчёта — по нему отчёт открывается.
    pub id: String,
    pub kind: Kind,
    pub path: String,
    pub started: DateTime<Local>,
    /// Что проверяли (для проверки файлов).
    pub targets: Vec<String>,
    pub alerts: usize,
    pub warns: usize,
    pub infos: usize,
    pub cancelled: bool,
    pub incomplete: bool,
    /// Сколько из `warns` — сбои самой проверки, а не находки.
    pub failures: usize,
    /// Сколько из `alerts` и `warns` пользователь уже разобрал: доверяет
    /// или файл в карантине. Заполняет [`mark_handled`].
    pub handled_alerts: usize,
    pub handled_warns: usize,
    #[serde(skip)]
    problems: Vec<Problem>,
}

/// Отметить находки, которым пользователь доверяет, и файлы в карантине.
pub fn mark_handled(
    entries: &mut [ReportEntry],
    trusted: &[crate::settings::Trusted],
    quarantine: &[QuarantineEntry],
) {
    let keys: HashSet<String> = trusted
        .iter()
        .map(|t| short(&t.key))
        .chain(
            quarantine
                .iter()
                .map(|q| short(&quarantine_key(&q.original_path, &q.sha256))),
        )
        .collect();
    for e in entries {
        let handled = |alert: bool| {
            e.problems
                .iter()
                .filter(|p| p.alert == alert && p.handled(&keys))
                .count()
        };
        (e.handled_alerts, e.handled_warns) = (handled(true), handled(false));
    }
}

/// Прочитать отчёт.
pub fn load(path: &Path) -> Result<Report> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| AppError::Io(format!("{}: {e}", path.display())))
}

/// Прочитать отчёт по id (имени каталога) внутри `scans`.
pub fn load_by_id(scans: &Path, id: &str) -> Result<Report> {
    if id.contains(['/', '\\']) || id.contains("..") || Kind::from_dir(id).is_none() {
        return Err(AppError::Io(format!("invalid report id: {id}")));
    }
    load(&scans.join(id).join("scan.json"))
}

/// Удалить отчёт по id.
pub fn delete_by_id(scans: &Path, id: &str) -> Result<()> {
    if id.contains(['/', '\\']) || id.contains("..") || Kind::from_dir(id).is_none() {
        return Err(AppError::Io(format!("invalid report id: {id}")));
    }
    let dir = scans.join(id);
    std::fs::remove_dir_all(&dir).map_err(|e| AppError::Io(format!("{}: {e}", dir.display())))
}

/// Все отчёты, новые первыми.
pub fn list(scans: &Path) -> Vec<ReportEntry> {
    let Ok(rd) = std::fs::read_dir(scans) else {
        return Vec::new();
    };
    let mut out: Vec<ReportEntry> = rd
        .flatten()
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().into_owned();
            let kind = Kind::from_dir(&id)?;
            let path = e.path().join("scan.json");
            if !path.is_file() {
                return None;
            }
            // Сводка, если есть; у старых отчётов — разбираем целиком и
            // сохраняем сводку на будущее
            let sum_path = e.path().join(SUMMARY_FILE);
            let saved = std::fs::read(&sum_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Summary>(&b).ok());
            let sum = match saved {
                Some(s) if s.problems.is_some() => s,
                old => match load(&path) {
                    Ok(r) => {
                        let sum = Summary::of(&r);
                        if let Ok(t) = serde_json::to_string(&sum) {
                            let _ = smoky_scanner::store::write_atomic(&sum_path, t.as_bytes());
                        }
                        sum
                    }
                    Err(_) => old?,
                },
            };
            Some(ReportEntry {
                id,
                kind,
                path: path.display().to_string(),
                started: sum.started,
                targets: sum.targets,
                alerts: sum.alerts,
                warns: sum.warns,
                infos: sum.infos,
                cancelled: sum.cancelled,
                incomplete: sum.incomplete,
                failures: sum.failures,
                handled_alerts: 0,
                handled_warns: 0,
                problems: sum.problems.unwrap_or_default(),
            })
        })
        .collect();
    out.sort_by_key(|e| std::cmp::Reverse(e.started));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::finding::SystemInfo;
    use smoky_core::Finding;
    use smoky_scanner::store::guard::TempDir;

    fn report() -> Report {
        Report {
            smoky_version: "0.1.0".into(),
            started: Local::now(),
            finished: Local::now(),
            system: SystemInfo::default(),
            findings: vec![
                Finding::new("A", Severity::Alert, "a"),
                Finding::new("B", Severity::Info, "b"),
            ],
            targets: Vec::new(),
        }
    }

    #[test]
    fn save_list_load() {
        let dir = std::env::temp_dir().join(format!("smoky-rep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _guard = TempDir(dir.clone());
        let r = report();
        let p1 = save(&dir, Kind::Triage, &r).unwrap();
        let p2 = save(&dir, Kind::Triage, &r).unwrap();
        assert_ne!(p1.path, p2.path);
        // Хэш — тех байтов, что на диске
        let disk = std::fs::read(&p1.path).unwrap();
        assert_eq!(p1.sha256, hex::encode(Sha256::digest(&disk)));
        save(&dir, Kind::FileScan, &r).unwrap();
        std::fs::create_dir_all(dir.join("junk")).unwrap();

        let list = list(&dir);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].alerts, 1);
        assert_eq!(list[0].infos, 1);
        let back = load_by_id(&dir, &list[0].id).unwrap();
        assert_eq!(back.findings.len(), 2);
        assert!(load_by_id(&dir, "../etc").is_err());
        assert!(load_by_id(&dir, "junk").is_err());
        assert!(delete_by_id(&dir, "../etc").is_err());
        delete_by_id(&dir, &list[0].id).unwrap();
        assert_eq!(super::list(&dir).len(), 2);
    }

    fn with(findings: Vec<Finding>) -> Report {
        Report {
            findings,
            ..report()
        }
    }

    #[test]
    fn trusted_and_quarantined_are_handled() {
        let sha = "ab".repeat(32);
        let det = |path: &str| {
            Finding::new("File Scan", Severity::Alert, format!("{path} — R"))
                .with_data(serde_json::json!({ "path": path, "sha256": sha }))
        };
        let group = Finding::new("Windows Services", Severity::Warn, "Suspicious (2)")
            .with_data(serde_json::json!([{ "name": "a" }, { "name": "b" }]));
        let r = with(vec![
            det(r"C:\a.exe"),
            det(r"C:\b.exe"),
            group,
            Finding::new("RDP", Severity::Warn, "RDP is on, port 3389"),
        ]);
        let dir = std::env::temp_dir().join(format!("smoky-handled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = save(&dir, Kind::FileScan, &r).unwrap();
        // Сводка прежней версии: без новых полей, пересобирается из отчёта
        let old = serde_json::json!({ "started": r.started, "alerts": 2, "warns": 2, "infos": 0 });
        std::fs::write(p.path.with_file_name(SUMMARY_FILE), old.to_string()).unwrap();

        let trust = |key: &str| crate::settings::Trusted {
            key: key.into(),
            label: String::new(),
        };
        let handled = |trusted: &[crate::settings::Trusted], q: &[QuarantineEntry]| {
            let mut l = list(&dir);
            mark_handled(&mut l, trusted, q);
            assert_eq!((l[0].alerts, l[0].warns), (2, 2));
            (l[0].handled_alerts, l[0].handled_warns)
        };
        assert_eq!(handled(&[], &[]), (0, 0));
        assert_eq!(handled(&[trust(&format!("sha256:{sha}"))], &[]), (2, 0));
        assert_eq!(
            handled(&[trust("finding:RDP|RDP is on, port #")], &[]),
            (0, 1)
        );
        // Доверие одному элементу группы её не закрывает
        let a = trust(r#"item:Windows Services|[["name","a"]]"#);
        let b = trust(r#"item:Windows Services|[["name","b"]]"#);
        assert_eq!(handled(std::slice::from_ref(&a), &[]), (0, 0));
        assert_eq!(handled(&[a, b], &[]), (0, 1));
        // В карантине только один из двух одинаковых файлов
        let q = QuarantineEntry {
            id: "0".repeat(32),
            original_path: r"c:\A.exe".into(),
            sha256: sha.clone(),
            size: 1,
            quarantined_at: Local::now(),
            detections: Vec::new(),
            zone_identifier: None,
        };
        assert_eq!(handled(&[], &[q]), (1, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_checks_are_not_clean() {
        let info = |c: &str, m: &str| Finding::new(c, Severity::Info, m);
        let state = |f: Finding| completeness(&with(vec![f]));
        assert_eq!(
            state(info(
                "File Scan",
                "Scanned 5 file(s), 1.0 MB — 0 detection(s)"
            )),
            (false, false)
        );
        let data = serde_json::json!({ "incomplete": { "cancelled": true, "files_scanned": 2 } });
        assert_eq!(state(info("File Scan", "x").with_data(data)), (true, true));
        // Отчёты прежних версий
        let clamav = Finding::new("File Scan", Severity::Warn, "ClamAV failed: x");
        assert_eq!(Summary::of(&with(vec![clamav.clone()])).failures, 1);
        assert_eq!(state(clamav), (false, true));
        assert_eq!(
            state(info(
                "File Scan",
                "Scanned 5 file(s), 1.0 MB — 0 detection(s) — cancelled, results are incomplete"
            )),
            (true, true)
        );
        assert_eq!(
            state(info(
                "File Scan",
                "Scanned 0 file(s), 0.0 MB — 0 detection(s)"
            )),
            (false, true)
        );
        assert_eq!(state(smoky_analysis::sigma::not_installed()), (false, true));
        let cov = |source: &str, status: &str| {
            info("Coverage", "x")
                .with_data(serde_json::json!([{ "source": source, "status": status }]))
        };
        assert_eq!(state(cov("Prefetch", "no_access")), (false, true));
        assert_eq!(state(cov("Prefetch", "partial")), (false, false));
        assert_eq!(state(cov("Microsoft Defender", "failed")), (false, false));
        assert_eq!(state(cov("Windows Update", "failed")), (false, false));
        assert_eq!(state(cov("DNS cache", "failed")), (false, true));
    }
}
