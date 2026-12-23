//! Встроенный ClamAV: `clamd` и `freshclam` из комплекта smoky.
//!
//! smoky кладёт рядом с собой готовые программы ClamAV (папка `clamav\`) и
//! вызывает их отдельными процессами — libclamav (GPL-2.0-only) в smoky не
//! линкуется. База ClamAV лежит в каталоге данных пользователя и
//! скачивается `freshclam` (через прокси из настроек smoky, если он задан).
//!
//! Проверка идёт через `clamd`: он загружает базу один раз (десятки секунд
//! и около 1 ГБ памяти), а файлы получает потоком (`INSTREAM`) по TCP на
//! 127.0.0.1. Поток, а не путь: `clamd` не нужен доступ к файлу и не
//! важна кодировка пути. После проверки `clamd` завершается — память не
//! держится, пока smoky просто открыт.
//!
//! Изоляция — плюс отдельного процесса: ошибка в разборе вредоносного
//! файла роняет `clamd`, а не smoky.

use crate::clamav::ClamHit;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(windows)]
const EXT: &str = ".exe";
#[cfg(not(windows))]
const EXT: &str = "";

/// Сколько ждать, пока `clamd` загрузит базу.
pub const START_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Где лежит ClamAV и его данные.
#[derive(Debug, Clone)]
pub struct ClamPaths {
    /// Папка с `clamd.exe`, `freshclam.exe` и их DLL (из комплекта smoky).
    pub engine: PathBuf,
    /// Рабочая папка: конфиги `clamd.conf`, `freshclam.conf`.
    pub work: PathBuf,
    /// База ClamAV (`*.cvd`, `*.cld`).
    pub db: PathBuf,
}

impl ClamPaths {
    /// Комплект на месте: есть и `clamd`, и `freshclam`.
    pub fn engine_present(&self) -> bool {
        self.clamd().is_file() && self.freshclam().is_file()
    }

    pub fn clamd(&self) -> PathBuf {
        self.engine.join(format!("clamd{EXT}"))
    }

    pub fn freshclam(&self) -> PathBuf {
        self.engine.join(format!("freshclam{EXT}"))
    }

    fn freshclam_conf(&self) -> PathBuf {
        self.work.join("freshclam.conf")
    }

    fn clamd_conf(&self) -> PathBuf {
        self.work.join("clamd.conf")
    }
}

/// Версия одной части базы: `daily`, `main`, `bytecode`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DbPart {
    pub name: String,
    pub version: u32,
    /// Дата сборки из заголовка, как её пишет ClamAV: `07 Dec 2026 06-40 -0500`.
    pub built: String,
}

/// Разобрать заголовок файла базы ClamAV:
/// `ClamAV-VDB:07 Dec 2026 06-40 -0500:28204:2103457:90:…`.
pub fn parse_header(name: &str, header: &[u8]) -> Option<DbPart> {
    let text = String::from_utf8_lossy(header);
    let rest = text.strip_prefix("ClamAV-VDB:")?;
    let mut it = rest.split(':');
    let built = it.next()?.trim().to_string();
    let version = it.next()?.trim().parse().ok()?;
    Some(DbPart {
        name: name.to_string(),
        version,
        built,
    })
}

/// Части базы, которые лежат в папке (`main`, `daily`, `bytecode`).
/// `.cld` (после поэтапных обновлений) важнее `.cvd` с тем же именем.
pub fn db_parts(db: &Path) -> Vec<DbPart> {
    let mut out: Vec<DbPart> = Vec::new();
    for name in ["main", "daily", "bytecode"] {
        for ext in ["cld", "cvd"] {
            let p = db.join(format!("{name}.{ext}"));
            let mut header = [0u8; 512];
            let ok = std::fs::File::open(&p)
                .and_then(|mut f| f.read_exact(&mut header))
                .is_ok();
            if let Some(part) = ok.then(|| parse_header(name, &header)).flatten() {
                out.push(part);
                break;
            }
        }
    }
    out
}

/// База скачана: есть хотя бы `main` и `daily`.
pub fn db_ready(db: &Path) -> bool {
    let parts = db_parts(db);
    ["main", "daily"]
        .iter()
        .all(|n| parts.iter().any(|p| p.name == *n))
}

/// Путь для конфигов и командной строки ClamAV. Программы ClamAV под
/// Windows открывают файлы в кодировке ANSI, и путь с кириллицей
/// (`C:\Users\Иван\…`) они не найдут — берём короткое имя 8.3, если оно
/// есть.
fn clam_path(p: &Path) -> String {
    #[cfg(windows)]
    {
        let s = p.display().to_string();
        if !s.is_ascii() {
            if let Some(short) = short_path(p) {
                return short;
            }
        }
        s
    }
    #[cfg(not(windows))]
    {
        p.display().to_string()
    }
}

#[cfg(windows)]
fn short_path(p: &Path) -> Option<String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: строка завершена нулём, буфер передаётся с его длиной
    let n = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let s = std::ffi::OsString::from_wide(&buf[..n])
        .to_string_lossy()
        .into_owned();
    s.is_ascii().then_some(s)
}

#[cfg(windows)]
fn no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}
#[cfg(not(windows))]
fn no_window(_: &mut Command) {}

/// Прокси для `freshclam`: `HTTPProxyServer` (со схемой — её понимает
/// libcurl, в том числе `socks5h://`) и `HTTPProxyPort`. Логин и пароль в
/// URL прокси — `HTTPProxyUsername`/`HTTPProxyPassword`.
fn proxy_lines(proxy: &str) -> Vec<String> {
    let proxy = proxy.trim();
    // Перевод строки добавил бы в конфиг чужую директиву
    if proxy.chars().any(char::is_control) {
        return Vec::new();
    }
    let Some((scheme, rest)) = proxy.split_once("://") else {
        return Vec::new();
    };
    let rest = rest.trim_end_matches('/');
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, rest),
    };
    let Some((host, port)) = hostport.rsplit_once(':') else {
        return Vec::new();
    };
    let mut out = vec![
        format!("HTTPProxyServer {}://{host}", scheme.to_ascii_lowercase()),
        format!("HTTPProxyPort {port}"),
    ];
    if let Some((user, pass)) = auth.and_then(|a| a.split_once(':')) {
        out.push(format!("HTTPProxyUsername {user}"));
        out.push(format!("HTTPProxyPassword {pass}"));
    }
    out
}

/// Текст `freshclam.conf`.
pub fn freshclam_conf(db: &str, proxy: &str) -> String {
    let mut lines = vec![
        "# Создан smoky перед запуском freshclam; правки затрутся".to_string(),
        format!("DatabaseDirectory {db}"),
        "DatabaseMirror database.clamav.net".to_string(),
        "ConnectTimeout 30".to_string(),
        "ReceiveTimeout 600".to_string(),
    ];
    lines.extend(proxy_lines(proxy));
    lines.join("\n") + "\n"
}

/// Текст `clamd.conf`: только 127.0.0.1, размеры — как у проверки YARA.
pub fn clamd_conf(db: &str, port: u16, max_file_mb: u64, threads: usize) -> String {
    let max_file_mb = max_file_mb.max(1);
    [
        "# Создан smoky перед запуском clamd; правки затрутся".to_string(),
        format!("DatabaseDirectory {db}"),
        format!("TCPSocket {port}"),
        "TCPAddr 127.0.0.1".to_string(),
        "Foreground yes".to_string(),
        format!("MaxThreads {}", threads.max(1)),
        format!("MaxFileSize {max_file_mb}M"),
        format!("MaxScanSize {}M", max_file_mb * 4),
        format!("StreamMaxLength {}M", max_file_mb + 1),
        "ReadTimeout 300".to_string(),
        "CommandReadTimeout 30".to_string(),
    ]
    .join("\n")
        + "\n"
}

fn write_conf(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    crate::store::write_atomic(path, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Версия движка и базы — как у `clamscan --version`:
/// `ClamAV 1.5.5/28204/Mon Dec  7 06:40:00 2026` (без базы — `ClamAV 1.5.5`).
pub fn version(paths: &ClamPaths) -> Option<String> {
    write_conf(
        &paths.freshclam_conf(),
        &freshclam_conf(&clam_path(&paths.db), ""),
    )
    .ok()?;
    let mut cmd = Command::new(paths.freshclam());
    cmd.arg(format!(
        "--config-file={}",
        clam_path(&paths.freshclam_conf())
    ))
    .arg("--version")
    .stdin(Stdio::null())
    .stderr(Stdio::null());
    no_window(&mut cmd);
    let out = cmd.output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    v.starts_with("ClamAV").then_some(v)
}

/// Чем закончилось обновление базы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Updated {
    /// Скачаны новые части базы.
    Downloaded,
    /// База уже свежая.
    UpToDate,
}

/// Строка вывода `freshclam` без шкалы прогресса. Шкала (`Time: … [===>]
/// 1.2MiB/22MiB`) приходит через `\r`; её отдаём реже.
fn is_progress(line: &str) -> bool {
    line.trim_start().starts_with("Time:")
}

/// Скачать или обновить базу ClamAV. `log` получает строки вывода
/// `freshclam`, шкалу прогресса — не чаще 4 раз в секунду.
pub fn update(
    paths: &ClamPaths,
    proxy: &str,
    cancel: Option<&Arc<AtomicBool>>,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, String> {
    if !paths.engine_present() {
        return Err(format!(
            "{}: ClamAV is not bundled here",
            paths.engine.display()
        ));
    }
    std::fs::create_dir_all(&paths.db).map_err(|e| format!("{}: {e}", paths.db.display()))?;
    write_conf(
        &paths.freshclam_conf(),
        &freshclam_conf(&clam_path(&paths.db), proxy),
    )?;
    let mut cmd = Command::new(paths.freshclam());
    cmd.arg(format!(
        "--config-file={}",
        clam_path(&paths.freshclam_conf())
    ))
    .arg("--stdout")
    .arg("--show-progress")
    .current_dir(&paths.engine)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    no_window(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{}: {e}", paths.freshclam().display()))?;
    let stderr = child.stderr.take().expect("piped");
    let err_text = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut s);
        s
    });

    let mut errors: Vec<String> = Vec::new();
    let mut last_bar = Instant::now() - Duration::from_secs(1);
    let mut reader = BufReader::new(child.stdout.take().expect("piped"));
    let mut buf = Vec::new();
    let mut cancelled = false;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            let _ = child.kill();
            break;
        }
        buf.clear();
        // Строки делятся и `\n`, и `\r` (шкала прогресса переписывает себя)
        match read_segment(&mut reader, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if is_progress(line) {
            if last_bar.elapsed() >= Duration::from_millis(250) {
                last_bar = Instant::now();
                log(line);
            }
            continue;
        }
        if line.starts_with("ERROR") || line.contains("FAILED") || line.contains("Forbidden") {
            errors.push(line.to_string());
        }
        log(line);
    }
    let status = child.wait().ok().and_then(|s| s.code());
    let stderr = err_text.join().unwrap_or_default();
    if cancelled {
        return Err("cancelled".into());
    }
    // 0 — скачано, 1 — база уже свежая; остальное — ошибка
    match status {
        Some(0) => Ok(Updated::Downloaded),
        Some(1) => Ok(Updated::UpToDate),
        code => {
            errors.extend(
                stderr
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(String::from),
            );
            let mut msg = errors
                .iter()
                .rev()
                .find(|l| l.contains("ERROR") || l.contains("Forbidden"))
                .or_else(|| errors.last())
                .cloned()
                .unwrap_or_else(|| format!("freshclam exited with {code:?}"));
            // 403 от CDN ClamAV — блокировка по стране или по частоте запросов
            if msg.contains("403") || msg.contains("Forbidden") || msg.contains("Blocked") {
                msg.push_str(" — the ClamAV CDN refused the download (region block or rate limit): set a proxy in Settings → Network");
            }
            Err(msg)
        }
    }
}

/// Прочитать кусок вывода до `\n` или `\r`.
fn read_segment(r: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut n = 0;
    loop {
        let (done, used) = {
            let avail = r.fill_buf()?;
            if avail.is_empty() {
                return Ok(n);
            }
            match avail.iter().position(|&b| b == b'\n' || b == b'\r') {
                Some(i) => {
                    buf.extend_from_slice(&avail[..i]);
                    (true, i + 1)
                }
                None => {
                    buf.extend_from_slice(avail);
                    (false, avail.len())
                }
            }
        };
        r.consume(used);
        n += used;
        if done {
            return Ok(n);
        }
    }
}

/// Запущенный `clamd`. При `Drop` завершается.
pub struct Clamd {
    child: Child,
    addr: SocketAddr,
}

/// Свободный порт на 127.0.0.1.
fn free_port() -> Result<u16, String> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("no free local port: {e}"))
}

impl Clamd {
    /// Запустить `clamd` и дождаться, пока он загрузит базу (`PONG` на
    /// `PING`). `threads` — сколько файлов проверять одновременно.
    pub fn start(
        paths: &ClamPaths,
        max_file_size: u64,
        threads: usize,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<Self, String> {
        if !paths.engine_present() {
            return Err(format!(
                "{}: ClamAV is not bundled here",
                paths.engine.display()
            ));
        }
        if !db_ready(&paths.db) {
            return Err("ClamAV database is not downloaded".into());
        }
        let port = free_port()?;
        let mb = (max_file_size / (1024 * 1024)).max(1);
        write_conf(
            &paths.clamd_conf(),
            &clamd_conf(&clam_path(&paths.db), port, mb, threads + 1),
        )?;
        // Сообщения clamd — в файл: канал, который никто не читает,
        // заполнился бы и остановил его
        let log_path = paths.work.join("clamd.log");
        let log =
            std::fs::File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
        let mut cmd = Command::new(paths.clamd());
        cmd.arg(format!("--config-file={}", clam_path(&paths.clamd_conf())))
            .arg("--foreground")
            .current_dir(&paths.engine)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        no_window(&mut cmd);
        let child = cmd
            .spawn()
            .map_err(|e| format!("{}: {e}", paths.clamd().display()))?;
        let mut me = Self {
            child,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        };
        let start = Instant::now();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("cancelled".into());
            }
            if let Ok(Some(status)) = me.child.try_wait() {
                let err = std::fs::read(&log_path)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                let line = err
                    .lines()
                    .rev()
                    .find(|l| l.contains("ERROR"))
                    .or_else(|| err.lines().last())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                return Err(format!("clamd exited ({status}) {line}").trim().to_string());
            }
            if me.command(b"zPING\0").is_ok_and(|r| r == "PONG") {
                return Ok(me);
            }
            if start.elapsed() > START_TIMEOUT {
                return Err(format!(
                    "clamd did not load its database in {} s",
                    START_TIMEOUT.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn connect(&self) -> std::io::Result<TcpStream> {
        let s = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2))?;
        s.set_read_timeout(Some(Duration::from_secs(300)))?;
        s.set_write_timeout(Some(Duration::from_secs(60)))?;
        Ok(s)
    }

    /// Короткая команда: ответ до `\0`.
    fn command(&self, cmd: &[u8]) -> std::io::Result<String> {
        let mut s = self.connect()?;
        s.write_all(cmd)?;
        read_reply(&mut s)
    }

    /// Проверить содержимое файла. `Ok(None)` — чисто, `Ok(Some(имя))` —
    /// найдено.
    pub fn scan_file(&self, path: &Path) -> Result<Option<String>, String> {
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut s = self.connect().map_err(|e| format!("clamd: {e}"))?;
        let io = |e: std::io::Error| format!("clamd: {e}");
        s.write_all(b"zINSTREAM\0").map_err(io)?;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            s.write_all(&(n as u32).to_be_bytes()).map_err(io)?;
            s.write_all(&chunk[..n]).map_err(io)?;
        }
        s.write_all(&0u32.to_be_bytes()).map_err(io)?;
        let reply = read_reply(&mut s).map_err(io)?;
        parse_reply(&reply)
    }
}

impl Drop for Clamd {
    fn drop(&mut self) {
        let _ = self.command(b"zSHUTDOWN\0");
        for _ in 0..30 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Ответ `clamd` до `\0` (команды с префиксом `z`).
fn read_reply(s: &mut TcpStream) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match s.read(&mut byte)? {
            0 => break,
            _ if byte[0] == 0 => break,
            _ => out.push(byte[0]),
        }
        if out.len() > 64 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

/// `stream: OK` → чисто, `stream: Win.Test.EICAR_HC-1 FOUND` → найдено,
/// `… ERROR` → ошибка.
pub fn parse_reply(reply: &str) -> Result<Option<String>, String> {
    let body = reply.strip_prefix("stream:").unwrap_or(reply).trim();
    if body == "OK" {
        return Ok(None);
    }
    if let Some(sig) = body.strip_suffix(" FOUND") {
        return Ok(Some(sig.trim().to_string()));
    }
    Err(body
        .strip_suffix(" ERROR")
        .unwrap_or(body)
        .trim()
        .to_string())
}

/// Итог проверки через `clamd`.
#[derive(Debug, Default)]
pub struct ScanOutcome {
    pub hits: Vec<ClamHit>,
    /// Файлы, которые `clamd` не проверил: (путь, причина).
    pub errors: Vec<(String, String)>,
}

/// Проверить файлы через запущенный `clamd` в `threads` потоков. Файлы
/// больше `max_file_size` пропускаются (как и в YARA).
pub fn scan(
    clamd: &Clamd,
    files: &[PathBuf],
    max_file_size: u64,
    threads: usize,
    cancel: Option<&Arc<AtomicBool>>,
    progress: crate::clamav::Progress<'_>,
) -> Result<ScanOutcome, String> {
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let out = Mutex::new(ScanOutcome::default());
    // Подряд несколько отказов соединения — clamd упал: дальше не ждём
    let failures = AtomicUsize::new(0);
    let fatal: Mutex<Option<String>> = Mutex::new(None);
    let total = files.len();
    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            s.spawn(|| loop {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                    || fatal.lock().is_ok_and(|f| f.is_some())
                {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(path) = files.get(i) else { return };
                let too_big = std::fs::metadata(path).is_ok_and(|m| m.len() > max_file_size);
                if !too_big {
                    match clamd.scan_file(path) {
                        Ok(found) => {
                            failures.store(0, Ordering::Relaxed);
                            if let Some(signature) = found {
                                if let Ok(mut o) = out.lock() {
                                    o.hits.push(ClamHit {
                                        path: path.display().to_string(),
                                        signature,
                                    });
                                }
                            }
                        }
                        Err(e) if e.starts_with("clamd:") => {
                            if failures.fetch_add(1, Ordering::Relaxed) + 1 >= 5 {
                                if let Ok(mut f) = fatal.lock() {
                                    f.get_or_insert(e);
                                }
                                return;
                            }
                            if let Ok(mut o) = out.lock() {
                                o.errors.push((path.display().to_string(), e));
                            }
                        }
                        Err(e) => {
                            if let Ok(mut o) = out.lock() {
                                o.errors.push((path.display().to_string(), e));
                            }
                        }
                    }
                }
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                progress(d, total, path);
            });
        }
    });
    if let Some(e) = fatal.into_inner().ok().flatten() {
        return Err(e);
    }
    Ok(out.into_inner().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_db_header() {
        let mut h =
            b"ClamAV-VDB:07 Dec 2026 06-40 -0500:28204:2103457:90:abc:sig:builder:1765100000"
                .to_vec();
        h.resize(512, b' ');
        let p = parse_header("daily", &h).unwrap();
        assert_eq!(p.version, 28204);
        assert_eq!(p.built, "07 Dec 2026 06-40 -0500");
        assert!(parse_header("daily", b"garbage").is_none());
    }

    #[test]
    fn db_parts_prefers_cld_and_needs_main_and_daily() {
        let d = std::env::temp_dir().join(format!("smoky-clamdb-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let write = |name: &str, ver: u32| {
            let mut h =
                format!("ClamAV-VDB:01 Dec 2026 10-00 +0000:{ver}:1:90:x:y:z:1").into_bytes();
            h.resize(600, b' ');
            std::fs::write(d.join(name), h).unwrap();
        };
        write("daily.cvd", 100);
        assert!(!db_ready(&d));
        write("daily.cld", 105);
        write("main.cvd", 62);
        let parts = db_parts(&d);
        assert!(db_ready(&d));
        assert_eq!(
            parts.iter().find(|p| p.name == "daily").unwrap().version,
            105
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn replies() {
        assert_eq!(parse_reply("stream: OK"), Ok(None));
        assert_eq!(
            parse_reply("stream: Win.Test.EICAR_HC-1 FOUND"),
            Ok(Some("Win.Test.EICAR_HC-1".into()))
        );
        assert_eq!(
            parse_reply("INSTREAM size limit exceeded. ERROR"),
            Err("INSTREAM size limit exceeded.".into())
        );
    }

    #[test]
    fn configs() {
        let c = freshclam_conf(r"C:\data\clamav\db", "socks5h://user:pw@127.0.0.1:10808");
        assert!(c.contains(r"DatabaseDirectory C:\data\clamav\db"));
        assert!(c.contains("HTTPProxyServer socks5h://127.0.0.1\n"));
        assert!(c.contains("HTTPProxyPort 10808\n"));
        assert!(c.contains("HTTPProxyUsername user\n"));
        assert!(!freshclam_conf("x", "").contains("HTTPProxy"));
        for bad in ["http://a\nExtra yes:80", "http://u:p\r\nExtra yes@a:80"] {
            let c = freshclam_conf("x", bad);
            assert!(!c.contains("Extra") && !c.contains("HTTPProxy"), "{c}");
        }
        let d = clamd_conf("db", 3310, 100, 4);
        assert!(d.contains("TCPAddr 127.0.0.1\n"));
        assert!(d.contains("TCPSocket 3310\n"));
        assert!(d.contains("StreamMaxLength 101M\n"));
    }

    #[test]
    fn segments_split_on_cr_and_lf() {
        let mut r = BufReader::new(&b"a\rb\nc"[..]);
        let mut got = Vec::new();
        let mut buf = Vec::new();
        while read_segment(&mut r, &mut buf).unwrap() > 0 {
            got.push(String::from_utf8(buf.clone()).unwrap());
            buf.clear();
        }
        assert_eq!(got, ["a", "b", "c"]);
    }
}
