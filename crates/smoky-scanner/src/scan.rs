//! Проверка файлов: обход каталогов, SHA-256, сигнатуры YARA-X, подпись.

use serde::Serialize;
use sha2::{Digest, Sha256};
use smoky_analysis::FileInspector;
use smoky_core::snapshot::SignatureInfo;
use smoky_core::{Finding, Severity};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

/// Совпадение правила YARA.
#[derive(Debug, Clone, Serialize)]
pub struct RuleMatch {
    pub rule: String,
    pub namespace: String,
    pub description: String,
    pub author: String,
    /// Оценка правила из YARA Forge (0–100); без неё считаем 70.
    pub score: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reference: String,
}

/// Файл, на котором сработали сигнатуры.
#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// Почему не посчитан SHA-256 (файл заблокирован и т.п.): пустой хэш
    /// не должен молча уходить в отчёт и проверку репутации.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_error: Option<String>,
    pub severity: Severity,
    pub matches: Vec<RuleMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureInfo>,
}

impl Detection {
    pub fn max_score(&self) -> i64 {
        self.matches.iter().map(|m| m.score).max().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ScanSummary {
    /// Проверку отменили — список неполный.
    pub cancelled: bool,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub detections: Vec<Detection>,
    pub skipped: Vec<SkippedFile>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Файлы больше — пропускаются.
    pub max_file_size: u64,
    /// Время на один файл.
    pub timeout: Duration,
    /// Потоков сканирования (0 — по числу ядер).
    pub threads: usize,
    /// Флаг отмены: выставили — потоки доделывают текущий файл и выходят.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            threads: 0,
            cancel: None,
        }
    }
}

/// Порог оценки правила для ALERT; ниже — WARN.
pub const ALERT_SCORE: i64 = 80;
const DEFAULT_SCORE: i64 = 70;

/// Издатели, чья подпись снимает ALERT (из встроенных правил:
/// `processes.trusted_signers`, сравнение по префиксу).
static TRUSTED_SIGNERS: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| smoky_core::Rules::builtin().processes.trusted_signers);

fn trusted_vendor(sig: &SignatureInfo) -> bool {
    sig.trusted
        && TRUSTED_SIGNERS
            .iter()
            .any(|t| sig.signer.to_lowercase().starts_with(&t.to_lowercase()))
}

/// Уровень находки по оценкам правил и подписи файла.
///
/// Подпись понижает уровень на ступень, но осторожно:
/// - WARN → INFO — любая валидная подпись (правила на хакерские утилиты и
///   упаковщики часто срабатывают на подписанный софт);
/// - ALERT → WARN — только подпись доверенного издателя (Microsoft):
///   вредонос, подписанный украденным сертификатом, остаётся ALERT и
///   уходит в карантин.
pub fn severity(max_score: i64, signature: Option<&SignatureInfo>) -> Severity {
    severity_with(max_score, signature, false)
}

/// То же, но `engine_alert` — ALERT второго движка (ClamAV): его сигнатуры
/// точечные, подписью не понижаются вовсе.
pub fn severity_with(
    max_score: i64,
    signature: Option<&SignatureInfo>,
    engine_alert: bool,
) -> Severity {
    let base = if max_score >= ALERT_SCORE {
        Severity::Alert
    } else {
        Severity::Warn
    };
    let trusted = signature.is_some_and(|s| s.trusted);
    let vendor = signature.is_some_and(trusted_vendor);
    match base {
        Severity::Alert if vendor && !engine_alert => Severity::Warn,
        Severity::Alert => Severity::Alert,
        Severity::Warn if trusted => Severity::Info,
        s => s,
    }
}

/// Уровень обнаружения по всем совпадениям.
pub fn detection_severity(matches: &[RuleMatch], signature: Option<&SignatureInfo>) -> Severity {
    let max = matches.iter().map(|m| m.score).max().unwrap_or(0);
    let engine_alert = matches
        .iter()
        .any(|m| m.namespace == "ClamAV" && m.score >= ALERT_SCORE);
    severity_with(max, signature, engine_alert)
}

pub(crate) fn meta_rule(rule: &yara_x::Rule<'_, '_>) -> RuleMatch {
    let mut m = RuleMatch {
        rule: rule.identifier().to_string(),
        namespace: rule.namespace().to_string(),
        description: String::new(),
        author: String::new(),
        score: DEFAULT_SCORE,
        reference: String::new(),
    };
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("description", yara_x::MetaValue::String(s)) => m.description = s.to_string(),
            ("author", yara_x::MetaValue::String(s)) => m.author = s.to_string(),
            ("reference", yara_x::MetaValue::String(s)) => m.reference = s.to_string(),
            ("score", yara_x::MetaValue::Integer(i)) => m.score = i,
            ("score", yara_x::MetaValue::String(s)) => {
                if let Ok(i) = s.trim().parse() {
                    m.score = i;
                }
            }
            _ => {}
        }
    }
    m
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Развернуть цели в список файлов. Ссылки не раскрываем — так обход не
/// уходит в циклы и за пределы выбранной папки.
pub fn collect_files(targets: &[PathBuf], skipped: &mut Vec<SkippedFile>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for t in targets {
        for entry in walkdir::WalkDir::new(t).follow_links(false) {
            match entry {
                Ok(e) if e.file_type().is_file() => {
                    if let Some(reason) = cloud_placeholder(&e) {
                        skipped.push(SkippedFile {
                            path: e.path().display().to_string(),
                            reason,
                        });
                    } else {
                        out.push(e.into_path());
                    }
                }
                // Ссылки и junction не раскрываем, но и не молчим о них:
                // иначе пропуск выглядел бы как «чисто»
                Ok(e) if e.path_is_symlink() => skipped.push(SkippedFile {
                    path: e.path().display().to_string(),
                    reason: "link not followed".into(),
                }),
                Ok(_) => {}
                Err(err) => skipped.push(SkippedFile {
                    path: err
                        .path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| t.display().to_string()),
                    reason: err
                        .io_error()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| err.to_string()),
                }),
            }
        }
    }
    out
}

/// Облачный файл-заглушка (OneDrive и т.п.): чтение скачало бы его
/// целиком. Такие пропускаем с причиной.
#[cfg(windows)]
fn cloud_placeholder(e: &walkdir::DirEntry) -> Option<String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    let attrs = e.metadata().ok()?.file_attributes();
    (attrs
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0)
        .then(|| "cloud file not downloaded".into())
}

#[cfg(not(windows))]
fn cloud_placeholder(_: &walkdir::DirEntry) -> Option<String> {
    None
}

/// Прогресс: (проверено, всего, текущий файл).
pub type Progress<'a> = &'a (dyn Fn(usize, usize, &Path) + Sync);

enum Outcome {
    Clean(u64),
    Hit(Detection),
    Skip(SkippedFile),
}

fn scan_one(
    scanner: &mut yara_x::Scanner<'_>,
    path: &Path,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
) -> Outcome {
    let skip = |reason: String| {
        Outcome::Skip(SkippedFile {
            path: path.display().to_string(),
            reason,
        })
    };
    let size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => return skip(e.to_string()),
    };
    if size > opts.max_file_size {
        return skip(format!("больше {} МБ", opts.max_file_size / (1024 * 1024)));
    }
    let matches: Vec<RuleMatch> = match scanner.scan_file(path) {
        Ok(r) => r.matching_rules().map(|r| meta_rule(&r)).collect(),
        Err(yara_x::ScanError::Timeout) => return skip("таймаут сканирования".into()),
        Err(e) => return skip(e.to_string()),
    };
    if matches.is_empty() {
        return Outcome::Clean(size);
    }
    let (sha256, hash_error) = match sha256_file(path) {
        Ok(h) => (h, None),
        Err(e) => (String::new(), Some(e.to_string())),
    };
    let p = path.display().to_string();
    let signature = files.signature(&p);
    let signature = (signature.status != "NotSigned").then_some(signature);
    let mut matches = matches;
    matches.sort_by(|a, b| b.score.cmp(&a.score).then(a.rule.cmp(&b.rule)));
    Outcome::Hit(Detection {
        path: p,
        size,
        sha256,
        hash_error,
        severity: detection_severity(&matches, signature.as_ref()),
        matches,
        signature,
    })
}

/// Проверить файлы и папки.
pub fn scan(
    targets: &[PathBuf],
    rules: &yara_x::Rules,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
    progress: Progress<'_>,
) -> ScanSummary {
    let mut skipped = Vec::new();
    let list = collect_files(targets, &mut skipped);
    scan_list(list, skipped, rules, opts, files, progress)
}

/// Проверить готовый список файлов (`skipped` — уже пропущенные при обходе).
pub fn scan_list(
    list: Vec<PathBuf>,
    skipped: Vec<SkippedFile>,
    rules: &yara_x::Rules,
    opts: &ScanOptions,
    files: &(dyn FileInspector + Sync),
    progress: Progress<'_>,
) -> ScanSummary {
    let mut summary = ScanSummary {
        skipped,
        ..Default::default()
    };
    let total = list.len();
    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
        n => n,
    }
    .min(total.max(1));

    let (tx, rx) = mpsc::channel::<PathBuf>();
    for p in list {
        let _ = tx.send(p);
    }
    drop(tx);
    let rx = Mutex::new(rx);
    let done = AtomicUsize::new(0);
    let results = Mutex::new(Vec::<Outcome>::new());
    let cancelled = || {
        opts.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    };

    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut scanner = yara_x::Scanner::new(rules);
                scanner.set_timeout(opts.timeout);
                loop {
                    if cancelled() {
                        break;
                    }
                    let next = rx.lock().ok().and_then(|r| r.recv().ok());
                    let Some(path) = next else { break };
                    let outcome = scan_one(&mut scanner, &path, opts, files);
                    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                    progress(n, total, &path);
                    if let Ok(mut r) = results.lock() {
                        r.push(outcome);
                    }
                }
            });
        }
    });

    summary.cancelled = cancelled();
    for o in results.into_inner().unwrap_or_default() {
        match o {
            Outcome::Clean(size) => {
                summary.files_scanned += 1;
                summary.bytes_scanned += size;
            }
            Outcome::Hit(d) => {
                summary.files_scanned += 1;
                summary.bytes_scanned += d.size;
                summary.detections.push(d);
            }
            Outcome::Skip(s) => summary.skipped.push(s),
        }
    }
    summary
        .detections
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    summary.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    summary
}

/// Находки для отчёта: по одной на файл и итоговая.
pub fn findings(summary: &ScanSummary) -> Vec<Finding> {
    let mut out: Vec<Finding> = summary
        .detections
        .iter()
        .map(|d| {
            let top = &d.matches[0];
            let more = match d.matches.len() {
                1 => String::new(),
                n => format!(" (+{} more)", n - 1),
            };
            let signed = match &d.signature {
                Some(s) if s.trusted => format!(" — signed by {}", s.signer),
                _ => String::new(),
            };
            Finding::new(
                "File Scan",
                d.severity,
                format!("{} — {}{more}{signed}", d.path, top.rule),
            )
            .with_data(d)
        })
        .collect();

    let mut msg = format!(
        "Scanned {} file(s), {:.1} MB — {} detection(s)",
        summary.files_scanned,
        summary.bytes_scanned as f64 / (1024.0 * 1024.0),
        summary.detections.len()
    );
    if !summary.skipped.is_empty() {
        msg.push_str(&format!(", {} skipped", summary.skipped.len()));
    }
    if summary.cancelled {
        msg.push_str(" — cancelled, results are incomplete");
    }
    let mut total = Finding::new("File Scan", Severity::Info, msg);
    if !summary.skipped.is_empty() {
        total = total.with_data(summary.skipped.iter().take(200).collect::<Vec<_>>());
    }
    out.push(total);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Files(bool);
    impl FileInspector for Files {
        fn signature(&self, _path: &str) -> SignatureInfo {
            SignatureInfo {
                status: if self.0 { "Valid" } else { "NotSigned" }.into(),
                signer: if self.0 { "CN=Good Corp" } else { "" }.into(),
                trusted: self.0,
            }
        }
        fn sha256(&self, _path: &str) -> Option<String> {
            None
        }
    }

    fn rules() -> yara_x::Rules {
        yara_x::compile(
            r#"
            rule Evil_High { meta: description = "evil" score = 90 strings: $a = "EVIL-PAYLOAD" condition: $a }
            rule Packer_Low { meta: score = "60" strings: $a = "PACKED" condition: $a }
            "#,
        )
        .unwrap()
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("smoky-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("clean.txt"), "hello").unwrap();
        std::fs::write(d.join("sub").join("bad.bin"), "xx EVIL-PAYLOAD PACKED xx").unwrap();
        std::fs::write(d.join("packed.exe"), "PACKED").unwrap();
        std::fs::write(d.join("big.bin"), vec![0u8; 2048]).unwrap();
        d
    }

    #[test]
    fn scans_tree_scores_and_skips() {
        let d = dir("tree");
        let opts = ScanOptions {
            max_file_size: 1024,
            threads: 2,
            ..Default::default()
        };
        let calls = AtomicUsize::new(0);
        let s = scan(
            std::slice::from_ref(&d),
            &rules(),
            &opts,
            &Files(false),
            &|_, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        assert_eq!(s.files_scanned, 3);
        assert_eq!(s.skipped.len(), 1);
        assert_eq!(s.detections.len(), 2);
        let bad = &s.detections[0];
        assert!(bad.path.ends_with("bad.bin"));
        assert_eq!(bad.severity, Severity::Alert);
        assert_eq!(bad.matches[0].rule, "Evil_High");
        assert_eq!(bad.matches[1].score, 60);
        assert_eq!(bad.sha256.len(), 64);
        assert_eq!(s.detections[1].severity, Severity::Warn);

        let f = findings(&s);
        assert_eq!(f.len(), 3);
        assert!(f[0].message.contains("Evil_High (+1 more)"));
        assert!(f[2].message.contains("2 detection(s), 1 skipped"));
    }

    #[test]
    fn cancel_stops_early() {
        let d = dir("cancel");
        let flag = Arc::new(AtomicBool::new(true));
        let opts = ScanOptions {
            cancel: Some(flag),
            ..Default::default()
        };
        let s = scan(&[d], &rules(), &opts, &Files(false), &|_, _, _| {});
        assert!(s.cancelled);
        assert_eq!(s.files_scanned, 0);
        assert!(findings(&s).last().unwrap().message.contains("cancelled"));
    }

    #[test]
    fn trusted_signature_lowers_severity() {
        let d = dir("signed");
        let s = scan(
            &[d],
            &rules(),
            &ScanOptions::default(),
            &Files(true),
            &|_, _, _| {},
        );
        // Подпись стороннего издателя ALERT не снимает, WARN → INFO
        assert_eq!(s.detections[0].severity, Severity::Alert);
        assert_eq!(s.detections[1].severity, Severity::Info);
        assert!(findings(&s)[0].message.contains("signed by CN=Good Corp"));
    }

    #[test]
    fn severity_rules_for_signatures() {
        let sig = |signer: &str, trusted: bool| SignatureInfo {
            status: if trusted { "Valid" } else { "Revoked" }.into(),
            signer: signer.into(),
            trusted,
        };
        let ms = sig("CN=Microsoft Windows", true);
        let other = sig("CN=Good Corp", true);
        let revoked = sig("", false);
        assert_eq!(severity(90, Some(&ms)), Severity::Warn);
        assert_eq!(severity(90, Some(&other)), Severity::Alert);
        assert_eq!(severity(90, Some(&revoked)), Severity::Alert);
        assert_eq!(severity(70, Some(&other)), Severity::Info);
        // ALERT ClamAV не понижается даже подписью Microsoft
        assert_eq!(severity_with(90, Some(&ms), true), Severity::Alert);
    }
}
