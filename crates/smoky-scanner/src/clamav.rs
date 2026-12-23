//! ClamAV как второй движок: установленный пользователем `clamscan`,
//! запускаемый отдельной программой.
//!
//! libclamav распространяется по GPLv2-only и несовместима с GPL-3.0 при
//! линковке, поэтому smoky её не встраивает, а вызывает программы ClamAV и
//! разбирает их вывод. Основной путь — ClamAV из комплекта smoky через
//! `clamd` (см. [`crate::clamd`]); этот модуль — запасной, для своего
//! ClamAV, указанного в настройках.

use crate::scan::{detection_severity, Detection, RuleMatch, ScanSummary};
use crate::store::guard;
use serde::Serialize;
use smoky_analysis::FileInspector;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Найденный ClamAV.
#[derive(Debug, Clone, Serialize)]
pub struct ClamInfo {
    /// `clamscan.exe` своего ClamAV или папка встроенного.
    pub path: String,
    /// Строка `clamscan --version`: версия движка, базы и её дата.
    pub version: String,
    /// ClamAV из комплекта smoky (проверка через `clamd`).
    pub bundled: bool,
    /// База на месте. У своего ClamAV её ведёт его `freshclam`, считаем
    /// что есть.
    pub has_db: bool,
    /// ClamAV найден, но не запускается: smoky работает с правами
    /// администратора, а программа лежит там, где её может подменить
    /// процесс без прав.
    #[serde(default)]
    pub refused: bool,
}

/// Срабатывание сигнатуры ClamAV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamHit {
    pub path: String,
    pub signature: String,
}

#[cfg(windows)]
const EXE: &str = "clamscan.exe";
#[cfg(not(windows))]
const EXE: &str = "clamscan";

#[cfg(windows)]
fn no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}
#[cfg(not(windows))]
fn no_window(_: &mut Command) {}

impl ClamInfo {
    /// Почему проверка ClamAV не выполнена (см. [`Self::refused`]).
    pub fn refused_text(&self) -> String {
        format!(
            "{} was not started: smoky runs as administrator, and programs without administrator rights can change this file. Run smoky without administrator rights or install ClamAV into Program Files",
            self.path
        )
    }
}

/// Где искать `clamscan`: свой путь из настроек, стандартные папки, PATH.
///
/// Program Files — раньше PATH: туда пишет только администратор, а
/// подложить `clamscan.exe` в каталог из PATH пользователя может любой
/// процесс. Относительные элементы PATH (от текущего каталога) пропускаем.
fn candidates(custom: Option<&str>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(c) = custom.map(str::trim).filter(|c| !c.is_empty()) {
        let p = PathBuf::from(c.trim_matches('"'));
        // Указали папку — ищем в ней
        out.push(if p.is_dir() { p.join(EXE) } else { p });
    }
    for pf in guard::program_files() {
        out.push(pf.join("ClamAV").join(EXE));
    }
    if let Some(path) = std::env::var_os("PATH") {
        out.extend(
            std::env::split_paths(&path)
                .filter(|d| d.is_absolute())
                .map(|d| d.join(EXE)),
        );
    }
    out
}

/// Запускаем только файл с именем `clamscan(.exe)`: путь приходит из
/// настроек и от интерфейса, и «проба» `--version` иначе запустила бы
/// что угодно.
fn is_clamscan(p: &Path) -> bool {
    p.is_absolute()
        && p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(EXE))
}

/// Найти ClamAV и узнать его версию. `None` — не установлен. С правами
/// администратора запускается только программа из Program Files; есть
/// лишь другая — [`ClamInfo::refused`].
pub fn detect(custom: Option<&str>) -> Option<ClamInfo> {
    let found: Vec<PathBuf> = candidates(custom)
        .into_iter()
        .filter(|p| is_clamscan(p) && p.is_file())
        .collect();
    if !guard::elevated() {
        return probe(found);
    }
    let (safe, refused) = protected_only(found);
    probe(safe).or(refused)
}

/// Программы из Program Files (настоящими путями) и, если первой нашлась
/// другая, — отказ с её путём.
fn protected_only(found: Vec<PathBuf>) -> (Vec<PathBuf>, Option<ClamInfo>) {
    let refused = found
        .iter()
        .find(|p| guard::in_program_files(p).is_none())
        .map(|p| ClamInfo {
            path: p.display().to_string(),
            version: "ClamAV (not started as administrator)".into(),
            bundled: false,
            has_db: true,
            refused: true,
        });
    let safe = found
        .iter()
        .filter_map(|p| guard::in_program_files(p))
        .collect();
    (safe, refused)
}

/// Первая программа, которая отвечает на `--version` как ClamAV.
fn probe(found: Vec<PathBuf>) -> Option<ClamInfo> {
    found.into_iter().find_map(|p| {
        let mut cmd = Command::new(&p);
        cmd.arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        no_window(&mut cmd);
        let out = cmd.output().ok()?;
        let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
        version.starts_with("ClamAV").then(|| ClamInfo {
            path: p.display().to_string(),
            version,
            bundled: false,
            has_db: true,
            refused: false,
        })
    })
}

/// Разобрать строку вывода `clamscan`: `путь: Имя.Сигнатуры FOUND`.
/// Пути в Windows содержат `:`, поэтому делим по последнему `": "`.
pub fn parse_line(line: &str) -> Option<ClamHit> {
    let line = line.trim_end();
    let rest = line.strip_suffix(" FOUND")?;
    let (path, sig) = rest.rsplit_once(": ")?;
    Some(ClamHit {
        path: path.to_string(),
        signature: sig.trim().to_string(),
    })
}

/// Строка о проверенном файле (`путь: OK`, `: FOUND`, `: Empty file` …),
/// а не служебное сообщение: нужна для прогресса.
fn is_file_line(line: &str) -> bool {
    line.contains(": ") && !line.starts_with("LibClamAV") && !line.starts_with("WARNING")
}

/// Оценка сигнатуры ClamAV по шкале YARA Forge: потенциально
/// нежелательные и эвристики — WARN, остальное — ALERT.
pub fn score(signature: &str) -> i64 {
    let s = signature.to_ascii_lowercase();
    if s.starts_with("pua.") || s.starts_with("heuristics.") || s.contains(".pua.") {
        60
    } else {
        90
    }
}

/// Прогресс: (обработано файлов, всего, файл).
pub type Progress<'a> = &'a (dyn Fn(usize, usize, &Path) + Sync);

/// Проверить файлы ClamAV. Список путей передаётся через `--file-list`.
pub fn scan(
    exe: &Path,
    files: &[PathBuf],
    max_file_size: u64,
    cancel: Option<&Arc<AtomicBool>>,
    progress: Progress<'_>,
) -> Result<Vec<ClamHit>, String> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    if !is_clamscan(exe) {
        return Err(format!("{}: not clamscan", exe.display()));
    }
    // Случайное имя и create_new: заранее подложенный файл или ссылка с
    // предсказуемым именем не перехватят список
    let list = guard::scratch_dir().join(format!("smoky-clam-{}.txt", uuid::Uuid::new_v4()));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&list)
            .map_err(|e| e.to_string())?;
        for p in files {
            writeln!(f, "{}", p.display()).map_err(|e| e.to_string())?;
        }
    }
    let mb = (max_file_size / (1024 * 1024)).max(1);
    let mut cmd = Command::new(exe);
    cmd.arg("--no-summary")
        .arg("--stdout")
        .arg(format!("--max-filesize={mb}M"))
        .arg(format!("--max-scansize={}M", mb * 4))
        .arg(format!("--file-list={}", list.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    no_window(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", exe.display()))?;

    let stdout = child.stdout.take().expect("piped");
    let stderr = child.stderr.take().expect("piped");
    let total = files.len();
    let err_text = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut BufReader::new(stderr), &mut s);
        s
    });

    let mut hits = Vec::new();
    let done_flag = AtomicBool::new(false);
    let mut status = None;
    std::thread::scope(|s| {
        // Отмена: убиваем процесс, чтение stdout тогда закончится само
        let watcher = s.spawn(|| {
            while !done_flag.load(Ordering::Relaxed) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            false
        });
        let mut done = 0;
        // Строки читаем байтами: строка не в UTF-8 (путь в кодировке ANSI)
        // не должна обрывать чтение и терять все следующие FOUND
        let mut reader = BufReader::new(stdout);
        let mut raw = Vec::new();
        loop {
            raw.clear();
            match reader.read_until(b'\n', &mut raw) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\r', '\n']);
            if let Some(h) = parse_line(line) {
                hits.push(h);
            }
            if is_file_line(line) {
                done += 1;
                let path = line.rsplit_once(": ").map_or("", |(p, _)| p);
                progress(done.min(total), total, Path::new(path));
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
        }
        done_flag.store(true, Ordering::Relaxed);
        if watcher.join().unwrap_or(false) || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            let _ = child.kill();
        }
        status = child.wait().ok();
    });
    let _ = std::fs::remove_file(&list);
    let stderr = err_text.join().unwrap_or_default();

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Ok(hits);
    }
    // 0 — чисто, 1 — найдено, 2 — ошибка (но найденное до ошибки верно)
    match status.and_then(|s| s.code()) {
        Some(0) => Ok(hits),
        Some(1) if !hits.is_empty() => Ok(hits),
        // Код «найдено», но ни одной строки FOUND не разобрали — считать
        // это «чисто» нельзя
        Some(1) => Err("clamscan reported detections that could not be parsed".into()),
        _ if !hits.is_empty() => Ok(hits),
        _ => {
            let msg = stderr
                .lines()
                .find(|l| l.contains("ERROR"))
                .or_else(|| stderr.lines().next())
                .unwrap_or(crate::update::tr(
                    "clamscan failed",
                    "clamscan завершился с ошибкой",
                ))
                .trim()
                .to_string();
            Err(msg)
        }
    }
}

/// Добавить срабатывания ClamAV в итог проверки: к уже найденному файлу —
/// ещё одно совпадение, новый файл — новая находка.
pub fn merge(summary: &mut ScanSummary, hits: Vec<ClamHit>, files: &(dyn FileInspector + Sync)) {
    for h in hits {
        let m = RuleMatch {
            rule: h.signature.clone(),
            namespace: "ClamAV".into(),
            description: String::new(),
            author: "ClamAV".into(),
            score: score(&h.signature),
            reference: String::new(),
            location: String::new(),
        };
        // Регистр — по Unicode: пути с кириллицей в разном регистре — один файл
        let key = h.path.to_lowercase();
        let same = |d: &&mut Detection| d.path.to_lowercase() == key;
        if let Some(d) = summary.detections.iter_mut().find(same) {
            if !d.matches.iter().any(|x| x.rule == m.rule) {
                d.matches.push(m);
                d.matches
                    .sort_by(|a, b| b.score.cmp(&a.score).then(a.rule.cmp(&b.rule)));
                d.severity = detection_severity(&d.matches, d.signature.as_ref());
            }
            continue;
        }
        let signature = files.signature(&h.path);
        let signature = (signature.status != "NotSigned").then_some(signature);
        let size = std::fs::metadata(&h.path).map(|m| m.len()).unwrap_or(0);
        let (sha256, hash_error) = match crate::scan::sha256_file(Path::new(&h.path)) {
            Ok(x) => (x, None),
            Err(e) => (String::new(), Some(e.to_string())),
        };
        let zone = smoky_core::motw::read(&h.path);
        summary.detections.push(Detection {
            zone,
            sha256,
            hash_error,
            severity: detection_severity(std::slice::from_ref(&m), signature.as_ref()),
            path: h.path,
            size,
            matches: vec![m],
            signature,
        });
    }
    summary
        .detections
        .sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::SignatureInfo;
    use smoky_core::Severity;

    #[test]
    fn parses_windows_paths() {
        let h = parse_line(r"C:\Users\me\Downloads\eicar.com: Win.Test.EICAR_HC-1 FOUND").unwrap();
        assert_eq!(h.path, r"C:\Users\me\Downloads\eicar.com");
        assert_eq!(h.signature, "Win.Test.EICAR_HC-1");
        assert!(parse_line(r"C:\a\b.exe: OK").is_none());
        assert!(parse_line("LibClamAV Warning: something").is_none());
        let h = parse_line("/tmp/x: y: PUA.Win.Tool.Foo FOUND\r").unwrap();
        assert_eq!(h.path, "/tmp/x: y");
        assert!(is_file_line(r"C:\a\b.exe: OK"));
        assert!(!is_file_line("LibClamAV Warning: x: y"));
    }

    #[test]
    fn scores() {
        assert_eq!(score("PUA.Win.Packer.Upx"), 60);
        assert_eq!(score("Heuristics.Phishing.Email"), 60);
        assert_eq!(score("Win.Trojan.Agent-123"), 90);
    }

    struct NoSig;
    impl FileInspector for NoSig {
        fn signature(&self, _: &str) -> SignatureInfo {
            SignatureInfo {
                status: "NotSigned".into(),
                signer: String::new(),
                trusted: false,
                ..Default::default()
            }
        }
        fn sha256(&self, _: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn merge_adds_and_extends() {
        let mut s = ScanSummary::default();
        s.detections.push(Detection {
            path: r"C:\a.exe".into(),
            size: 1,
            sha256: "x".into(),
            hash_error: None,
            severity: Severity::Warn,
            zone: None,
            matches: vec![RuleMatch {
                rule: "SUSP_Packer".into(),
                namespace: "default".into(),
                description: String::new(),
                author: String::new(),
                score: 60,
                reference: String::new(),
                location: String::new(),
            }],
            signature: None,
        });
        merge(
            &mut s,
            vec![
                ClamHit {
                    path: r"c:\A.exe".into(),
                    signature: "Win.Trojan.X".into(),
                },
                ClamHit {
                    path: r"C:\nope\b.dll".into(),
                    signature: "PUA.Win.Y".into(),
                },
            ],
            &NoSig,
        );
        assert_eq!(s.detections.len(), 2);
        let a = &s.detections[0];
        assert_eq!(a.severity, Severity::Alert);
        assert_eq!(a.matches[0].namespace, "ClamAV");
        assert_eq!(s.detections[1].severity, Severity::Warn);
    }

    /// С правами администратора программа из папки пользователя не
    /// запускается, и об этом есть понятное сообщение.
    #[test]
    fn clamscan_outside_program_files_is_refused() {
        let p = std::env::temp_dir().join(format!("smoky-clamscan-{}", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let (safe, refused) = protected_only(vec![p.clone()]);
        assert!(safe.is_empty());
        let r = refused.unwrap();
        assert!(r.refused);
        assert!(r.refused_text().contains(&p.display().to_string()));
        let _ = std::fs::remove_file(&p);
        assert!(protected_only(Vec::new()).1.is_none());
    }

    #[test]
    fn missing_clamscan_not_detected() {
        assert!(detect(Some("/definitely/not/here/clamscan")).is_none() || which_exists());
    }

    fn which_exists() -> bool {
        candidates(None).iter().any(|p| p.is_file())
    }
}
