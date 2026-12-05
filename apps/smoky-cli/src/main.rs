//! smoky-cli — запуск проверок без интерфейса.
//!
//! `smoky-cli triage` — IR-триаж системы (порт IRScout): процессы, сеть,
//! автозапуск, службы, WMI, BITS, журналы, Defender, фаервол → находки с MITRE ATT&CK → `scan.json`.
//! Код выхода: 0 — чисто, 1 — есть WARN, 2 — есть ALERT.

use chrono::Local;
use clap::{Parser, Subcommand};
use smoky_core::{Finding, Report, Rules, Severity};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "smoky-cli",
    version,
    about = "smoky — антивирус для Windows (CLI)"
)]
struct Cli {
    /// Не раскрашивать вывод
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// IR-триаж системы: процессы, сеть, закрепление, журналы, защита
    Triage {
        /// Каталог для результатов (по умолчанию scans\ рядом с exe)
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Свой файл правил (по умолчанию rules.toml рядом с exe, иначе встроенные)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Не сравнивать с прошлым запуском и не сохранять baseline.json
        #[arg(long)]
        no_baseline: bool,
    },
    /// Проверить файлы и папки сигнатурами YARA
    Scan {
        /// Файлы и папки
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Каталог базы сигнатур (по умолчанию signatures\ рядом с exe)
        #[arg(long)]
        db_dir: Option<PathBuf>,
        /// Пропускать файлы больше, МБ
        #[arg(long, default_value_t = 100)]
        max_size_mb: u64,
        /// Потоков сканирования (0 — по числу ядер)
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Поместить файлы с ALERT в карантин
        #[arg(long)]
        quarantine: bool,
        /// Каталог для результатов (по умолчанию scans\ рядом с exe)
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Скачать свежую базу YARA Forge
    UpdateRules {
        /// Пакет: core (меньше ложных срабатываний), extended или full
        #[arg(long, default_value = "core")]
        package: String,
        /// Каталог базы сигнатур (по умолчанию signatures\ рядом с exe)
        #[arg(long)]
        db_dir: Option<PathBuf>,
    },
    /// Карантин: список, восстановление, удаление
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
        /// Каталог карантина (по умолчанию quarantine\ рядом с exe)
        #[arg(long, global = true)]
        dir: Option<PathBuf>,
    },
    /// Вывести встроенные правила — основа для своего rules.toml
    DumpRules,
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Показать файлы в карантине
    List,
    /// Вернуть файл на место (или в --to)
    Restore {
        /// id записи или его начало
        id: String,
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Удалить файл из карантина насовсем
    Delete {
        /// id записи или его начало
        id: String,
    },
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

struct Out {
    color: bool,
}

impl Out {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn finding(&self, f: &Finding) {
        let code = match f.severity {
            Severity::Alert => "1;31",
            Severity::Warn => "33",
            Severity::Info => "90",
        };
        println!(
            "{} {} :: {}",
            self.paint(code, &format!("[{}]", f.severity)),
            f.category,
            f.message
        );
    }
}

/// Сравнить с прошлым запуском (`baseline.json` в каталоге результатов)
/// и сохранить текущий снимок.
fn baseline_diff(path: &Path, snapshot: &smoky_core::snapshot::SystemSnapshot) -> Finding {
    use smoky_analysis::baseline::{diff, Baseline};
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
    let saved = serde_json::to_string_pretty(&current)
        .map_err(|e| e.to_string())
        .and_then(|j| std::fs::write(path, j).map_err(|e| e.to_string()));
    if let Err(e) = saved {
        eprintln!("Не удалось сохранить {}: {e}", path.display());
    }
    finding
}

fn triage(
    out: &Out,
    out_dir: Option<PathBuf>,
    rules_path: Option<PathBuf>,
    no_baseline: bool,
) -> Result<i32, String> {
    let rules_path = rules_path.unwrap_or_else(|| exe_dir().join("rules.toml"));
    let rules = Rules::load_or_builtin(&rules_path).map_err(|e| e.to_string())?;

    println!(
        "{}",
        out.paint(
            "1;35",
            &format!("===== smoky v{} — IR triage =====", smoky_core::VERSION)
        )
    );
    let system = smoky_collectors::system::system_info();
    if !system.is_admin {
        println!(
            "{}",
            out.paint("33", "Внимание: нет прав администратора — часть данных будет недоступна. Запустите от имени администратора.")
        );
    }

    let started = Local::now();
    let snapshot = smoky_collectors::collect(&rules, &mut |i, n, what| {
        println!("{}", out.paint("36", &format!("[{i}/{n}] {what}...")));
    });
    println!(
        "Собрано: процессов {}, соединений {}, автозапусков {}, задач {}, служб {}, DNS {}, Prefetch {}, pipes {}, WMI {}, BITS {}, событий {}",
        snapshot.processes.len(),
        snapshot.connections.len(),
        snapshot.autoruns.len(),
        snapshot.tasks.len(),
        snapshot.services.len(),
        snapshot.dns.len(),
        snapshot.prefetch.len(),
        snapshot.pipes.len(),
        snapshot.wmi.filters.len() + snapshot.wmi.consumers.len() + snapshot.wmi.bindings.len(),
        snapshot.bits.len(),
        snapshot
            .events
            .as_ref()
            .map_or("нет доступа".to_string(), |e| e.len().to_string())
    );

    let files = smoky_collectors::files::WinFiles::new();
    let mut findings = smoky_analysis::analyze(&snapshot, &rules, &files);

    let scans_root = out_dir.unwrap_or_else(|| exe_dir().join("scans"));
    std::fs::create_dir_all(&scans_root)
        .map_err(|e| format!("не удалось создать {}: {e}", scans_root.display()))?;
    if !no_baseline {
        findings.push(baseline_diff(&scans_root.join("baseline.json"), &snapshot));
    }
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.time.cmp(&b.time)));

    println!();
    for f in &findings {
        out.finding(f);
    }

    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system,
        findings,
    };

    let dir = scans_root.join(format!("IR_Scan_{}", started.format("%Y%m%d_%H%M%S")));
    let json_path = write_report(&dir, &report)?;

    let alerts = report.count(Severity::Alert);
    let warns = report.count(Severity::Warn);
    println!();
    println!("{}", out.paint("1;32", "===== Scan completed ====="));
    println!("JSON report    : {}", json_path.display());
    println!(
        "Total findings : {}  (ALERTS: {alerts}  WARNS: {warns})",
        report.findings.len()
    );
    Ok(report.exit_code())
}

fn write_report(dir: &Path, report: &Report) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("не удалось создать {}: {e}", dir.display()))?;
    let json_path = dir.join("scan.json");
    let json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    std::fs::write(&json_path, json)
        .map_err(|e| format!("не удалось записать {}: {e}", json_path.display()))?;
    Ok(json_path)
}

fn db_info_line(db: &smoky_scanner::SignatureDb) -> String {
    match &db.info {
        Some(i) => format!(
            "База: YARA Forge {} ({}), правил {}",
            i.package, i.version, db.rule_count
        ),
        None if db.builtin_only => format!("База: только встроенные правила ({})", db.rule_count),
        None => format!("База: свои правила, {} шт.", db.rule_count),
    }
}

fn scan_files(
    out: &Out,
    paths: Vec<PathBuf>,
    db_dir: Option<PathBuf>,
    opts: smoky_scanner::ScanOptions,
    quarantine: bool,
    out_dir: Option<PathBuf>,
) -> Result<i32, String> {
    println!(
        "{}",
        out.paint(
            "1;35",
            &format!("===== smoky v{} — file scan =====", smoky_core::VERSION)
        )
    );
    let db_dir = db_dir.unwrap_or_else(|| exe_dir().join("signatures"));
    let db = smoky_scanner::SignatureDb::load(&db_dir).map_err(|e| e.to_string())?;
    println!("{}", db_info_line(&db));
    if db.builtin_only {
        println!(
            "{}",
            out.paint(
                "33",
                "Внимание: база сигнатур не скачана, работают только встроенные правила. Выполните `smoky-cli update-rules`."
            )
        );
    }
    for src in &db.sources {
        if !src.errors.is_empty() {
            println!(
                "{}",
                out.paint(
                    "33",
                    &format!(
                        "  {}: пропущено правил с ошибками — {}",
                        src.file,
                        src.errors.len()
                    )
                )
            );
        }
    }

    let started = Local::now();
    let files = smoky_collectors::files::WinFiles::new();
    let color = out.color;
    let summary = smoky_scanner::scan(&paths, &db.rules, &opts, &files, &|n, total, _p| {
        if color && (n % 50 == 0 || n == total) {
            print!("\r  проверено {n} из {total}");
            if n == total {
                println!();
            }
        }
    });

    let mut findings = smoky_scanner::scan::findings(&summary);
    if quarantine {
        let q = smoky_scanner::Quarantine::new(exe_dir().join("quarantine"));
        for d in summary
            .detections
            .iter()
            .filter(|d| d.severity == Severity::Alert)
        {
            let rules = d.matches.iter().map(|m| m.rule.clone()).collect();
            match q.put(Path::new(&d.path), rules) {
                Ok(e) => findings.push(Finding::new(
                    "Quarantine",
                    Severity::Info,
                    format!("{} moved to quarantine (id {})", d.path, &e.id[..8]),
                )),
                Err(e) => findings.push(Finding::new(
                    "Quarantine",
                    Severity::Warn,
                    format!("Failed to quarantine: {e}"),
                )),
            }
        }
    }

    println!();
    for f in &findings {
        out.finding(f);
    }
    let report = Report {
        smoky_version: smoky_core::VERSION.to_string(),
        started,
        finished: Local::now(),
        system: smoky_collectors::system::system_info(),
        findings,
    };
    let dir = out_dir
        .unwrap_or_else(|| exe_dir().join("scans"))
        .join(format!("File_Scan_{}", started.format("%Y%m%d_%H%M%S")));
    let json_path = write_report(&dir, &report)?;
    println!();
    println!("{}", out.paint("1;32", "===== Scan completed ====="));
    println!("JSON report    : {}", json_path.display());
    println!(
        "Detections     : {}  (ALERTS: {}  WARNS: {})",
        summary.detections.len(),
        report.count(Severity::Alert),
        report.count(Severity::Warn)
    );
    Ok(report.exit_code())
}

fn update_rules(out: &Out, package: &str, db_dir: Option<PathBuf>) -> Result<(), String> {
    let db_dir = db_dir.unwrap_or_else(|| exe_dir().join("signatures"));
    std::fs::create_dir_all(&db_dir)
        .map_err(|e| format!("не удалось создать {}: {e}", db_dir.display()))?;
    let u = smoky_scanner::update::update(&db_dir, package, &mut |m| {
        println!("{}", out.paint("36", m));
    })
    .map_err(|e| e.to_string())?;
    let skipped: usize = u.sources.iter().map(|s| s.errors.len()).sum();
    println!(
        "{}",
        out.paint(
            "1;32",
            &format!(
                "Готово: YARA Forge {} {}, правил {} (пропущено с ошибками: {skipped}) → {}",
                u.info.package,
                u.info.version,
                u.rule_count,
                db_dir.display()
            )
        )
    );
    Ok(())
}

fn quarantine_cmd(action: QuarantineAction, dir: Option<PathBuf>) -> Result<(), String> {
    let q = smoky_scanner::Quarantine::new(dir.unwrap_or_else(|| exe_dir().join("quarantine")));
    match action {
        QuarantineAction::List => {
            let list = q.list();
            if list.is_empty() {
                println!("Карантин пуст");
            }
            for e in list {
                println!(
                    "{}  {}  {}  [{}]",
                    &e.id[..8],
                    e.quarantined_at.format("%Y-%m-%d %H:%M"),
                    e.original_path,
                    e.detections.join(", ")
                );
            }
        }
        QuarantineAction::Restore { id, to } => {
            let p = q.restore(&id, to.as_deref()).map_err(|e| e.to_string())?;
            println!("Восстановлен: {}", p.display());
        }
        QuarantineAction::Delete { id } => {
            let e = q.delete(&id).map_err(|e| e.to_string())?;
            println!("Удалён из карантина: {}", e.original_path);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let out = Out {
        color: !cli.no_color && std::io::stdout().is_terminal(),
    };
    match cli.command {
        Command::Triage {
            out_dir,
            rules,
            no_baseline,
        } => match triage(&out, out_dir, rules, no_baseline) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Scan {
            paths,
            db_dir,
            max_size_mb,
            threads,
            quarantine,
            out_dir,
        } => {
            let opts = smoky_scanner::ScanOptions {
                max_file_size: max_size_mb * 1024 * 1024,
                threads,
                ..Default::default()
            };
            match scan_files(&out, paths, db_dir, opts, quarantine, out_dir) {
                Ok(code) => ExitCode::from(code as u8),
                Err(e) => {
                    eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                    ExitCode::from(3)
                }
            }
        }
        Command::UpdateRules { package, db_dir } => match update_rules(&out, &package, db_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::Quarantine { action, dir } => match quarantine_cmd(action, dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", out.paint("31", &format!("Ошибка: {e}")));
                ExitCode::from(3)
            }
        },
        Command::DumpRules => {
            print!("{}", smoky_core::rules::DEFAULT_RULES);
            ExitCode::SUCCESS
        }
    }
}
