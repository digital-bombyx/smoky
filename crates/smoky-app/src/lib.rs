//! Общая логика приложений smoky: командной строки и интерфейса.
//!
//! - [`paths`] — где лежат данные (база, карантин, отчёты);
//! - [`triage`] — полный триаж системы с отчётом и сравнением с прошлым;
//! - [`scan_files`] — проверка файлов сигнатурами;
//! - [`reports`] — сохранение, список и чтение отчётов.

pub mod paths;
pub mod reports;
pub mod settings;

use chrono::Local;
use smoky_analysis::baseline::{diff, Baseline};
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Report, Rules, Severity};
use smoky_scanner::{Quarantine, ScanOptions, ScanSummary, SignatureDb};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("правила: {0}")]
    Rules(#[from] smoky_core::rules::RulesError),
    #[error(transparent)]
    Db(#[from] smoky_scanner::signatures::DbError),
    #[error(transparent)]
    Update(#[from] smoky_scanner::update::UpdateError),
    #[error(transparent)]
    Quarantine(#[from] smoky_scanner::quarantine::QuarantineError),
    #[error("{0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, AppError>;

/// Отсортировать находки: сначала серьёзные, внутри — по времени.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.time.cmp(&b.time)));
}

/// Сравнить снимок с прошлым запуском и сохранить новый `baseline.json`.
pub fn baseline_diff(path: &Path, snapshot: &SystemSnapshot) -> Finding {
    let current = Baseline::from_snapshot(snapshot);
    let finding = match std::fs::read_to_string(path) {
        Err(_) => diff(None, &current),
        Ok(text) => match serde_json::from_str::<Baseline>(&text) {
            Ok(old) => diff(Some(&old), &current),
            Err(_) => Finding::new(
                "Baseline Diff",
                Severity::Warn,
                "Baseline file unreadable — recreated. If you didn't touch it, that's odd.",
            ),
        },
    };
    if let Ok(json) = serde_json::to_string_pretty(&current) {
        let _ = std::fs::write(path, json);
    }
    finding
}

/// Параметры триажа.
#[derive(Debug, Clone, Default)]
pub struct TriageOptions {
    /// Свой файл правил; иначе `rules.toml` в каталоге данных или встроенные.
    pub rules: Option<PathBuf>,
    /// Каталог результатов; иначе `scans\` в каталоге данных.
    pub out_dir: Option<PathBuf>,
    pub no_baseline: bool,
    /// Не проверять память процессов сигнатурами.
    pub no_memory: bool,
}

/// Итог триажа.
pub struct TriageResult {
    pub report: Report,
    pub report_path: PathBuf,
    pub snapshot: SystemSnapshot,
}

/// Полный триаж: сбор, анализ, сравнение с прошлым, отчёт на диске.
/// `progress(шаг, всего, что делаем)`.
pub fn triage(
    opts: &TriageOptions,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<TriageResult> {
    let rules_path = opts.rules.clone().unwrap_or_else(paths::rules_file);
    let rules = Rules::load_or_builtin(&rules_path)?;
    let system = smoky_collectors::system::system_info();
    let started = Local::now();

    // Сбор идёт своими шагами; память процессов — ещё один шаг в конце
    let extra = usize::from(!opts.no_memory);
    let mut last = 0;
    let snapshot = smoky_collectors::collect(&rules, &mut |step, total, what| {
        last = total + extra;
        progress(step, total + extra, what)
    });
    let files = smoky_collectors::files::WinFiles::new();
    let mut findings = smoky_analysis::analyze(&snapshot, &rules, &files);
    if !opts.no_memory {
        progress(last, last, "Scanning process memory with YARA");
        findings.extend(memory_findings(&snapshot));
    }

    let scans = opts.out_dir.clone().unwrap_or_else(paths::scans_dir);
    std::fs::create_dir_all(&scans)
        .map_err(|e| AppError::Io(format!("{}: {e}", scans.display())))?;
    if !opts.no_baseline {
        findings.push(baseline_diff(&scans.join("baseline.json"), &snapshot));
    }
    sort_findings(&mut findings);

    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system,
        findings,
    };
    let report_path = reports::save(&scans, reports::Kind::Triage, &report)?;
    Ok(TriageResult {
        report,
        report_path,
        snapshot,
    })
}

/// Чтение памяти через `smoky-collectors`.
struct ProcMemory;

impl smoky_scanner::memory::MemoryReader for ProcMemory {
    fn for_each_region(
        &self,
        pid: u32,
        max_region: usize,
        f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
    ) -> std::result::Result<(), String> {
        smoky_collectors::memory::for_each_exec_region(pid, max_region, f)
    }
}

/// Процессы, память которых не читаем: псевдопроцессы ядра и сам smoky.
const MEMORY_SKIP: [&str; 5] = [
    "system",
    "registry",
    "memcompression",
    "secure system",
    "idle",
];

/// YARA по исполняемой памяти процессов. Без скачанной базы смысла нет —
/// встроенные правила ловят только EICAR.
fn memory_findings(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let db = match load_db(None) {
        Ok(db) if !db.builtin_only => db,
        Ok(_) => {
            return vec![Finding::new(
                "Memory Scan",
                Severity::Info,
                "Process memory not scanned: the signature database isn't downloaded (smoky-cli update-rules)",
            )]
        }
        Err(e) => {
            return vec![Finding::new(
                "Memory Scan",
                Severity::Info,
                format!("Process memory not scanned: {e}"),
            )]
        }
    };
    let me = std::process::id();
    let targets: Vec<smoky_scanner::memory::Target> = snapshot
        .processes
        .iter()
        .filter(|p| p.pid > 4 && p.pid != me)
        .filter(|p| !MEMORY_SKIP.contains(&p.name.to_lowercase().as_str()))
        .map(|p| smoky_scanner::memory::Target {
            pid: p.pid,
            name: p.name.clone(),
            exe: p.exe.clone(),
        })
        .collect();
    let summary = smoky_scanner::memory::scan(
        &db.rules,
        &targets,
        &ProcMemory,
        &smoky_scanner::memory::MemoryOptions::default(),
        &|_, _, _| {},
    );
    smoky_scanner::memory::findings(&summary)
}

/// Параметры проверки файлов.
#[derive(Debug, Clone, Default)]
pub struct ScanFilesOptions {
    pub scan: ScanOptions,
    /// Каталог базы; иначе `signatures\` в каталоге данных.
    pub db_dir: Option<PathBuf>,
    /// Каталог результатов; иначе `scans\` в каталоге данных.
    pub out_dir: Option<PathBuf>,
    /// Поместить файлы с ALERT в карантин.
    pub quarantine_alerts: bool,
}

/// Итог проверки файлов.
pub struct ScanFilesResult {
    pub report: Report,
    pub report_path: PathBuf,
    pub summary: ScanSummary,
}

/// Через сколько дней база сигнатур считается устаревшей. YARA Forge
/// выпускает пакеты примерно раз в неделю.
pub const DB_STALE_DAYS: i64 = 7;

/// Сколько дней назад скачана база; `None` — базы нет.
pub fn db_age_days(db: &SignatureDb) -> Option<i64> {
    let downloaded = db.info.as_ref()?.downloaded?;
    Some((Local::now() - downloaded).num_days().max(0))
}

/// Базу пора обновить: её нет или она старше [`DB_STALE_DAYS`].
pub fn db_stale(db: &SignatureDb) -> bool {
    db_age_days(db).is_none_or(|d| d >= DB_STALE_DAYS)
}

/// Загрузить базу сигнатур (из кэша или собрать).
pub fn load_db(db_dir: Option<&Path>) -> Result<SignatureDb> {
    let dir = db_dir.map_or_else(paths::signatures_dir, Path::to_path_buf);
    Ok(SignatureDb::load(&dir)?)
}

/// Проверить файлы и папки. `progress(проверено, всего, файл)`.
pub fn scan_files(
    targets: &[PathBuf],
    db: &SignatureDb,
    opts: &ScanFilesOptions,
    progress: smoky_scanner::scan::Progress<'_>,
) -> Result<ScanFilesResult> {
    let started = Local::now();
    let files = smoky_collectors::files::WinFiles::new();
    let summary = smoky_scanner::scan(targets, &db.rules, &opts.scan, &files, progress);

    let mut findings = smoky_scanner::scan::findings(&summary);
    if opts.quarantine_alerts {
        let q = Quarantine::new(paths::quarantine_dir());
        for d in summary
            .detections
            .iter()
            .filter(|d| d.severity == Severity::Alert)
        {
            let rules = d.matches.iter().map(|m| m.rule.clone()).collect();
            findings.push(match q.put(Path::new(&d.path), rules) {
                Ok(e) => Finding::new(
                    "Quarantine",
                    Severity::Info,
                    format!("{} moved to quarantine (id {})", d.path, &e.id[..8]),
                ),
                Err(e) => Finding::new(
                    "Quarantine",
                    Severity::Warn,
                    format!("Failed to quarantine: {e}"),
                ),
            });
        }
    }
    sort_findings(&mut findings);

    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system: smoky_collectors::system::system_info(),
        findings,
    };
    let scans = opts.out_dir.clone().unwrap_or_else(paths::scans_dir);
    let report_path = reports::save(&scans, reports::Kind::FileScan, &report)?;
    Ok(ScanFilesResult {
        report,
        report_path,
        summary,
    })
}
