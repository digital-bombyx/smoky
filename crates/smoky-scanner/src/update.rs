//! Обновление базы: последний релиз YARA Forge с GitHub.
//!
//! Пакеты: `core` (≈5 тыс. правил, мало ложных срабатываний), `extended`
//! и `full` (больше правил, больше шума). Новый пакет сначала
//! компилируется во временном каталоге и только потом заменяет старый —
//! битая загрузка не ломает рабочую базу.

use crate::signatures::{self, DbInfo, SignatureDb};
use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const PACKAGES: &[&str] = &["core", "extended", "full"];
const REPO: &str = "https://github.com/YARAHQ/yara-forge/releases";
const API_LATEST: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
const MAX_ZIP: u64 = 64 * 1024 * 1024;
/// Предел распакованного `.yar`: архив 64 МБ при сжатии 1000:1 иначе
/// разворачивался бы в десятки гигабайт (zip-бомба).
pub const MAX_RULES_TEXT: u64 = 400 * 1024 * 1024;

/// Язык текстов о загрузках (ход и ошибки). Командная строка — по-русски,
/// окно включает английский и переводит его само (`serviceRu` в
/// `messages.ts`), чтобы текст шёл за языком интерфейса.
static ENGLISH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Тексты о загрузках — по-английски (вызывает окно).
pub fn use_english_texts() {
    ENGLISH.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Выбрать текст: английский для окна, русский для командной строки.
pub(crate) fn tr<T>(en: T, ru: T) -> T {
    if ENGLISH.load(std::sync::atomic::Ordering::Relaxed) {
        en
    } else {
        ru
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("{what} {0}: {allowed} core, extended, full", what = tr("unknown package", "неизвестный пакет"), allowed = tr("expected", "допустимы"))]
    Package(String),
    #[error("{what}: {0}", what = tr("network", "сеть"))]
    Http(String),
    #[error("{what}: {0}", what = tr("archive", "архив"))]
    Zip(String),
    #[error("integrity: {0}")]
    Integrity(String),
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error(transparent)]
    Db(#[from] signatures::DbError),
}

/// Прокси из настроек для всех загрузок smoky: `http://хост:порт`,
/// `socks5://хост:порт` … Пусто — системный прокси Windows (или
/// `HTTPS_PROXY`/`ALL_PROXY`).
static PROXY: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

/// Задать прокси для загрузок (пусто — без своего прокси).
pub fn set_proxy(url: &str) {
    if let Ok(mut p) = PROXY.write() {
        *p = url.trim().to_string();
    }
}

/// Прокси, заданный в настройках; пусто — не задан.
pub fn proxy() -> String {
    PROXY.read().map(|p| p.clone()).unwrap_or_default()
}

/// Проверить строку прокси: схема http, https, socks4, socks4a, socks5
/// или socks5h, хост и порт.
pub fn check_proxy(url: &str) -> Result<(), String> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url}: expected scheme://host:port"))?;
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return Err(format!("{url}: unsupported proxy scheme {scheme}"));
    }
    let hostport = rest
        .rsplit('@')
        .next()
        .unwrap_or(rest)
        .trim_end_matches('/');
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or_else(|| format!("{url}: no port"))?;
    if host.is_empty() || port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(format!("{url}: bad host or port"));
    }
    ureq::Proxy::new(url)
        .map(|_| ())
        .map_err(|e| format!("{url}: {e}"))
}

/// Корневые сертификаты берём из системы (на Windows — хранилище
/// сертификатов через SChannel): так загрузка работает и за корпоративным
/// прокси с собственным сертификатом.
pub(crate) fn agent() -> ureq::Agent {
    config().build().into()
}

type Config = ureq::config::ConfigBuilder<ureq::typestate::AgentScope>;

/// Агент для запросов с ключом в заголовке: по перенаправлениям не ходит.
/// Свои заголовки (`Auth-Key`, `x-apikey`) ureq повторил бы и на новом
/// адресе. Ответ проверять через [`refuse_redirect`].
pub(crate) fn keyed_agent() -> ureq::Agent {
    without_redirects(config()).build().into()
}

fn without_redirects(cfg: Config) -> Config {
    cfg.max_redirects(0)
}

/// Ответ-перенаправление на запрос с ключом — ошибка, а не данные.
pub(crate) fn refuse_redirect(
    resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    let resp = resp?;
    if resp.status().is_redirection() {
        return Err(ureq::Error::StatusCode(resp.status().as_u16()));
    }
    Ok(resp)
}

fn config() -> Config {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let provider = if cfg!(windows) {
        TlsProvider::NativeTls
    } else {
        TlsProvider::Rustls
    };
    let mut cfg = ureq::Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(provider)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_global(Some(std::time::Duration::from_secs(120)))
        .user_agent(concat!("smoky/", env!("CARGO_PKG_VERSION")));
    // Свой прокси из настроек важнее системного; неверная строка —
    // остаётся системный (проверяется при сохранении настроек)
    let proxy = proxy();
    if !proxy.is_empty() {
        if let Ok(p) = ureq::Proxy::new(&proxy) {
            cfg = cfg.proxy(Some(p));
        }
    }
    cfg
}

/// Версия пакета — дата сборки из шапки `.yar` (`Creation Date: 2026-11-29`
/// → `20261129`), она же тег релиза YARA Forge. Отдельный запрос за
/// тегом не нужен: архив берём по ссылке `/releases/latest/download/`.
pub fn package_version(rules_text: &str) -> Option<String> {
    rules_text
        .lines()
        .take(40)
        .find_map(|l| l.split_once("Creation Date:"))
        .map(|(_, d)| d.trim().replace('-', ""))
        .filter(|v| !v.is_empty())
}

fn get(
    agent: &ureq::Agent,
    url: &str,
    progress: &mut Progress<'_>,
) -> Result<Vec<u8>, UpdateError> {
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))?;
    let total = content_length(&resp);
    let mut data = Vec::new();
    read_body(&mut resp, MAX_ZIP, total, &mut data, progress)
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))?;
    Ok(data)
}

/// Ход загрузки большого файла: не чаще раза в секунду, поэтому быстрые
/// загрузки строк не добавляют.
pub(crate) struct Progress<'a> {
    name: &'a str,
    log: &'a mut dyn FnMut(&str),
    every: std::time::Duration,
    /// Поправка к числу принятых байт (докачка списков с запасом).
    pub(crate) shift: i64,
    last: std::time::Instant,
}

impl<'a> Progress<'a> {
    pub(crate) fn new(name: &'a str, log: &'a mut dyn FnMut(&str)) -> Self {
        Self {
            name,
            log,
            every: std::time::Duration::from_secs(1),
            shift: 0,
            last: std::time::Instant::now(),
        }
    }

    fn report(&mut self, done: u64, total: Option<u64>) {
        if self.last.elapsed() < self.every {
            return;
        }
        self.last = std::time::Instant::now();
        let done = done.saturating_add_signed(self.shift);
        (self.log)(&progress_line(self.name, done, total));
    }
}

fn progress_line(name: &str, done: u64, total: Option<u64>) -> String {
    let mb = |n: u64| format!("{:.1}", n as f64 / (1024.0 * 1024.0));
    match total.filter(|t| *t >= done) {
        Some(t) => tr(
            format!("Downloading {name}: {} of {} MB", mb(done), mb(t)),
            format!("Скачиваю {name}: {} из {} МБ", mb(done), mb(t)),
        ),
        None => tr(
            format!("Downloading {name}: {} MB", mb(done)),
            format!("Скачиваю {name}: {} МБ", mb(done)),
        ),
    }
}

/// Строка хода загрузки, а не отдельное сообщение: командная строка
/// обновляет её на месте.
pub fn is_progress(line: &str) -> bool {
    line.ends_with(" MB") || line.ends_with(" МБ")
}

pub(crate) fn content_length(resp: &ureq::http::Response<ureq::Body>) -> Option<u64> {
    resp.headers()
        .get("content-length")?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Дочитать ответ в `data`. При обрыве полученное остаётся в `data`.
pub(crate) fn read_body(
    resp: &mut ureq::http::Response<ureq::Body>,
    limit: u64,
    total: Option<u64>,
    data: &mut Vec<u8>,
    progress: &mut Progress<'_>,
) -> std::io::Result<()> {
    let mut reader = resp.body_mut().with_config().limit(limit).reader();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match reader.read(&mut buf)? {
            0 => return Ok(()),
            n => data.extend_from_slice(&buf[..n]),
        }
        progress.report(data.len() as u64, total);
    }
}

/// Достать `.yar` пакета из архива YARA Forge.
pub fn extract_rules(zip_bytes: &[u8], package: &str) -> Result<String, UpdateError> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| UpdateError::Zip(e.to_string()))?;
    let wanted = format!("yara-rules-{package}.yar");
    for i in 0..zip.len() {
        let mut f = zip
            .by_index(i)
            .map_err(|e| UpdateError::Zip(e.to_string()))?;
        let name = f
            .name()
            .map_err(|e| UpdateError::Zip(e.to_string()))?
            .into_owned();
        if name.rsplit('/').next() == Some(wanted.as_str()) {
            if f.size() > MAX_RULES_TEXT {
                return Err(UpdateError::Zip(format!(
                    "{wanted}: {} bytes unpacked, limit {MAX_RULES_TEXT}",
                    f.size()
                )));
            }
            // Заявленному размеру не верим: читаем не больше предела
            let mut bytes = Vec::new();
            (&mut f)
                .take(MAX_RULES_TEXT + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| UpdateError::Zip(e.to_string()))?;
            if bytes.len() as u64 > MAX_RULES_TEXT {
                return Err(UpdateError::Zip(format!(
                    "{wanted}: unpacked size over {MAX_RULES_TEXT} bytes"
                )));
            }
            return String::from_utf8(bytes).map_err(|e| UpdateError::Zip(e.to_string()));
        }
    }
    Err(UpdateError::Zip(tr(
        format!("{wanted} is missing"),
        format!("в архиве нет {wanted}"),
    )))
}

/// Итог обновления.
pub struct Updated {
    pub info: DbInfo,
    pub rule_count: usize,
    pub sources: Vec<signatures::SourceReport>,
    /// Ничего не скачивали: установлена последняя версия.
    pub up_to_date: bool,
}

fn write(path: &Path, data: &[u8]) -> Result<(), UpdateError> {
    crate::store::write_atomic(path, data).map_err(|e| UpdateError::Io(path.to_path_buf(), e))
}

/// Описание последнего релиза из API GitHub: тег и SHA-256 ассета.
struct Release {
    tag: Option<String>,
    digest: Option<String>,
}

/// SHA-256 ассета из API релизов GitHub (поле `digest`, `sha256:…`) и
/// тег релиза. `digest: None` — GitHub не опубликовал хэш для ассета.
fn latest_release(agent: &ureq::Agent, asset_name: &str) -> Result<Release, UpdateError> {
    let mut resp = agent
        .get(API_LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| UpdateError::Http(format!("{API_LATEST}: {e}")))?;
    let body = resp
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{API_LATEST}: {e}")))?;
    Ok(Release {
        tag: tag_from_release(&body),
        digest: digest_from_release(&body, asset_name),
    })
}

/// Тег релиза (`tag_name`) из ответа `releases/latest`, без префикса `v`.
pub fn tag_from_release(json: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    v.get("tag_name")?
        .as_str()
        .map(|t| t.trim().trim_start_matches(['v', 'V']).replace('-', ""))
        .filter(|t| !t.is_empty())
}

/// Версия YARA Forge — дата `ГГГГММДД`; другие строки не сравниваем.
fn version_number(v: &str) -> Option<u64> {
    (v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse().ok())
        .flatten()
}

/// Новая версия пакета не старее установленной: откат на старый пакет
/// (подменённый релиз, кэш зеркала) вернул бы удалённые ложные
/// срабатывания и убрал бы свежие правила.
pub fn check_not_older(
    installed: Option<&DbInfo>,
    package: &str,
    new_version: &str,
) -> Result<(), UpdateError> {
    let Some(old) = installed.filter(|i| i.package == package) else {
        return Ok(());
    };
    match (version_number(&old.version), version_number(new_version)) {
        (Some(o), Some(n)) if n < o => Err(UpdateError::Integrity(format!(
            "package {new_version} is older than the installed {} — refusing to roll back",
            old.version
        ))),
        _ => Ok(()),
    }
}

/// Установленная версия уже последняя: тот же пакет и тот же тег.
pub fn is_up_to_date(installed: Option<&DbInfo>, package: &str, tag: Option<&str>) -> bool {
    match (installed, tag) {
        (Some(i), Some(t)) => i.package == package && version_number(t).is_some() && i.version == t,
        _ => false,
    }
}

fn installed_info(dir: &Path) -> Option<DbInfo> {
    if !dir.join(signatures::FORGE_FILE).is_file() {
        return None;
    }
    std::fs::read_to_string(dir.join(signatures::INFO_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
}

/// Разобрать ответ `releases/latest`: digest нужного ассета.
pub fn digest_from_release(json: &[u8], asset_name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    v.get("assets")?
        .as_array()?
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(asset_name))?
        .get("digest")?
        .as_str()?
        .strip_prefix("sha256:")
        .map(|h| h.to_ascii_lowercase())
}

/// Контрольные файлы, на которых новая база не должна давать ALERT:
/// подменённый пакет с правилом «всё с MZ — вредонос» при включённом
/// автокарантине иначе унёс бы в карантин половину системы.
fn reference_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(sr) = std::env::var_os("SystemRoot") {
        let sys = Path::new(&sr).join("System32");
        for f in ["ntdll.dll", "kernel32.dll", "notepad.exe", "cmd.exe"] {
            out.push(sys.join(f));
        }
        out.push(Path::new(&sr).join("explorer.exe"));
    }
    out.into_iter().filter(|p| p.is_file()).collect()
}

/// Правила базы с высокой оценкой, сработавшие на контрольных файлах.
pub fn sanity_check(rules: &yara_x::Rules, files: &[PathBuf]) -> Vec<String> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(std::time::Duration::from_secs(30));
    let mut bad = Vec::new();
    for f in files {
        let Ok(res) = scanner.scan_file(f) else {
            continue;
        };
        for r in res.matching_rules() {
            if r.namespace() == signatures::BUILTIN_NAMESPACE {
                continue;
            }
            let m = crate::scan::meta_rule(&r);
            if m.score >= crate::scan::ALERT_SCORE {
                bad.push(format!("{} on {}", m.rule, f.display()));
            }
        }
    }
    bad
}

/// Когда последний раз узнавали про новую версию пакета. В своей папке:
/// файл рядом с правилами самопроверка сочла бы подменой пакета.
const LAST_CHECK_FILE: &str = "state/last-check.txt";

fn save_last_check(dir: &Path, at: DateTime<Local>) {
    let path = dir.join(LAST_CHECK_FILE);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Не записалось — окно просто раньше предложит обновить
    let _ = crate::store::write_atomic(&path, at.to_rfc3339().as_bytes());
}

/// Последняя удачная проверка обновления, даже если нового не было.
pub fn last_check(dir: &Path) -> Option<DateTime<Local>> {
    let text = std::fs::read_to_string(dir.join(LAST_CHECK_FILE)).ok()?;
    DateTime::parse_from_rfc3339(text.trim())
        .ok()
        .map(|d| d.with_timezone(&Local))
}

/// Скачать пакет и установить его в `dir`.
pub fn update(
    dir: &Path,
    package: &str,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, UpdateError> {
    let done = download_and_install(dir, package, log)?;
    save_last_check(dir, Local::now());
    Ok(done)
}

fn download_and_install(
    dir: &Path,
    package: &str,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, UpdateError> {
    if !PACKAGES.contains(&package) {
        return Err(UpdateError::Package(package.into()));
    }
    let agent = agent();

    let asset_name = format!("yara-forge-rules-{package}.zip");
    // Хэш и тег берём из API релизов отдельным запросом и сверяем со
    // скачанным: подмена или порча архива на CDN не пройдёт
    let release = latest_release(&agent, &asset_name)?;
    let installed = installed_info(dir);
    if is_up_to_date(installed.as_ref(), package, release.tag.as_deref()) {
        let info = installed.expect("checked above");
        log(&tr(
            format!(
                "{} {} is already the latest version, nothing to download",
                info.package, info.version
            ),
            format!(
                "Установлена последняя версия {} {} — скачивать нечего",
                info.package, info.version
            ),
        ));
        let db = SignatureDb::load(dir)?;
        let rule_count = db
            .rules
            .iter()
            .filter(|r| r.namespace() != signatures::BUILTIN_NAMESPACE)
            .count();
        return Ok(Updated {
            info,
            rule_count,
            sources: Vec::new(),
            up_to_date: true,
        });
    }
    log(&format!(
        "{} {asset_name}...",
        tr("Downloading", "Скачиваю")
    ));
    let expected = release.digest;
    let zip_bytes = get(
        &agent,
        &format!("{REPO}/latest/download/{asset_name}"),
        &mut Progress::new(&asset_name, log),
    )?;
    let sha256 = hex::encode(Sha256::digest(&zip_bytes));
    match &expected {
        Some(e) if *e != sha256 => {
            return Err(UpdateError::Integrity(format!(
                "{asset_name}: sha256 {sha256}, published {e}"
            )))
        }
        Some(_) => log(sha_matches()),
        None => log(tr(
            "The release publishes no SHA-256, checking with reference files",
            "Релиз не публикует SHA-256 ассета — проверяю контрольными файлами",
        )),
    }
    let rules_text = extract_rules(&zip_bytes, package)?;
    let version = package_version(&rules_text).unwrap_or_else(|| "unknown".into());
    check_not_older(installed.as_ref(), package, &version)?;

    install(
        dir,
        &rules_text,
        DbInfo {
            package: package.into(),
            version,
            downloaded: Some(Local::now()),
            sha256,
        },
        log,
    )
}

pub(crate) fn sha_matches() -> &'static str {
    tr(
        "SHA-256 matches the one published in the release",
        "SHA-256 совпадает с опубликованным в релизе",
    )
}

/// Проверить и установить текст правил в каталог базы.
pub fn install(
    dir: &Path,
    rules_text: &str,
    info: DbInfo,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, UpdateError> {
    log(tr("Compiling the rules...", "Компилирую правила..."));
    // Свой каталог на каждое обновление: параллельные обновления из окна
    // и из командной строки не мешают друг другу
    let staging = dir.join(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&staging).map_err(|e| UpdateError::Io(staging.clone(), e))?;
    let staged = staging.join(signatures::FORGE_FILE);
    crate::store::write(&staged, rules_text.as_bytes())
        .map_err(|e| UpdateError::Io(staged.clone(), e))?;
    let compiled = signatures::compile(std::slice::from_ref(&staged));
    let (rules, sources) = match compiled {
        Ok(x) => x,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e.into());
        }
    };
    let bad = sanity_check(&rules, &reference_files());
    if !bad.is_empty() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(UpdateError::Integrity(format!(
            "package flags core Windows files: {}",
            bad.join("; ")
        )));
    }
    // Встроенные правила не считаем — это число правил пакета
    let rule_count = rules
        .iter()
        .filter(|r| r.namespace() != signatures::BUILTIN_NAMESPACE)
        .count();
    drop(rules);

    let forge = dir.join(signatures::FORGE_FILE);
    std::fs::rename(&staged, &forge).map_err(|e| UpdateError::Io(forge.clone(), e))?;
    let _ = std::fs::remove_dir_all(&staging);
    let info_json = serde_json::to_string_pretty(&info).expect("serializable");
    write(&dir.join(signatures::INFO_FILE), info_json.as_bytes())?;
    // Кэш пересоберётся вместе со своими правилами из custom\
    let _ = std::fs::remove_file(dir.join(signatures::compiled_file()));
    std::fs::create_dir_all(dir.join(signatures::CUSTOM_DIR))
        .map_err(|e| UpdateError::Io(dir.to_path_buf(), e))?;
    // Сразу собрать кэш, чтобы первая проверка не ждала компиляции
    SignatureDb::load(dir)?;

    Ok(Updated {
        info,
        rule_count,
        sources,
        up_to_date: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::guard::TempDir;
    use std::io::Write;

    fn zip_with(name: &str, text: &str) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(text.as_bytes()).unwrap();
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    /// Сервер на один запрос: отвечает `response`, отдаёт полученное.
    fn serve(response: String) -> (u16, std::thread::JoinHandle<Option<String>>) {
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        l.set_nonblocking(true).unwrap();
        let h = std::thread::spawn(move || {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < until {
                let Ok((mut s, _)) = l.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                s.set_nonblocking(false).unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                s.write_all(response.as_bytes()).unwrap();
                return Some(String::from_utf8_lossy(&buf[..n]).to_lowercase());
            }
            None
        });
        (port, h)
    }

    fn redirect_pair() -> (
        u16,
        std::thread::JoinHandle<Option<String>>,
        std::thread::JoinHandle<Option<String>>,
    ) {
        let (to, target) =
            serve("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into());
        let (port, first) = serve(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{to}/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        (port, first, target)
    }

    #[test]
    fn download_reports_progress_and_keeps_all_bytes() {
        let body = "x".repeat(300_000);
        let (port, server) = serve(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let agent: ureq::Agent = config().proxy(None).build().into();
        let mut lines = Vec::new();
        let mut log = |m: &str| lines.push(m.to_string());
        let mut p = Progress::new("list", &mut log);
        p.every = std::time::Duration::ZERO;
        let data = get(&agent, &format!("http://127.0.0.1:{port}/x"), &mut p).unwrap();
        server.join().unwrap();
        assert_eq!(data.len(), body.len());
        assert!(lines.iter().all(|l| is_progress(l)), "{lines:?}");
        assert!(lines.last().unwrap().contains("list: 0.3 "), "{lines:?}");
    }

    #[test]
    fn progress_is_quiet_for_fast_downloads_and_odd_lengths() {
        let mut n = 0;
        let mut log = |_: &str| n += 1;
        Progress::new("list", &mut log).report(1, Some(2));
        assert_eq!(n, 0);
        // Получено больше заявленного: «5 из 2» не показываем
        assert!(!progress_line("x", 5 << 20, Some(2 << 20)).contains("2.0"));
        assert!(!is_progress("IOC: MalwareBazaar..."));
    }

    #[test]
    fn key_is_not_sent_after_a_redirect() {
        let (port, first, target) = redirect_pair();
        let agent: ureq::Agent = without_redirects(config()).proxy(None).build().into();
        let r = refuse_redirect(
            agent
                .get(format!("http://127.0.0.1:{port}/"))
                .header("Auth-Key", "secret")
                .call(),
        );
        assert!(matches!(r, Err(ureq::Error::StatusCode(302))), "{r:?}");
        assert!(first.join().unwrap().unwrap().contains("auth-key: secret"));
        assert_eq!(target.join().unwrap(), None);
    }

    #[test]
    fn plain_downloads_follow_redirects() {
        let (port, first, target) = redirect_pair();
        let agent: ureq::Agent = config().proxy(None).build().into();
        let mut r = agent
            .get(format!("http://127.0.0.1:{port}/"))
            .call()
            .unwrap();
        assert_eq!(r.body_mut().read_to_string().unwrap(), "ok");
        assert!(first.join().unwrap().is_some() && target.join().unwrap().is_some());
    }

    #[test]
    fn last_check_is_remembered() {
        let dir = std::env::temp_dir().join(format!("smoky-lastcheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(last_check(&dir), None);
        let now = Local::now();
        save_last_check(&dir, now);
        assert_eq!(last_check(&dir), Some(now));
        // Рядом с правилами ничего не появляется: самопроверка следит за
        // файлами верхнего уровня
        assert!(std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .all(|e| e.path().is_dir()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_package_from_zip() {
        let z = zip_with(
            "packages/core/yara-rules-core.yar",
            "rule a { condition: true }",
        );
        assert_eq!(
            extract_rules(&z, "core").unwrap(),
            "rule a { condition: true }"
        );
        assert!(extract_rules(&z, "full").is_err());
    }

    #[test]
    fn install_replaces_db_and_rejects_broken() {
        let dir = std::env::temp_dir().join(format!("smoky-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _guard = TempDir(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let info = DbInfo {
            package: "core".into(),
            version: "20261129".into(),
            ..Default::default()
        };
        let u = install(
            &dir,
            "rule a { condition: true }",
            info.clone(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(u.rule_count, 1);
        assert!(dir.join(signatures::compiled_file()).is_file());

        // Битые правила не заменяют рабочую базу
        assert!(install(&dir, "rule {", info, &mut |_| {}).is_err());
        let db = SignatureDb::load(&dir).unwrap();
        assert!(!db.builtin_only);
        assert_eq!(db.info.unwrap().version, "20261129");
    }

    #[test]
    fn digest_parsed_from_release_json() {
        let json = br#"{"assets":[{"name":"a.zip","digest":"sha256:ABCD"},{"name":"b.zip"}]}"#;
        assert_eq!(digest_from_release(json, "a.zip").as_deref(), Some("abcd"));
        assert_eq!(digest_from_release(json, "b.zip"), None);
        assert_eq!(digest_from_release(b"oops", "a.zip"), None);
    }

    #[test]
    fn sanity_check_rejects_rules_hitting_reference_files() {
        let dir = std::env::temp_dir().join(format!("smoky-sanity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TempDir(dir.clone());
        let reference = dir.join("ntdll.dll");
        std::fs::write(&reference, b"MZ\x90\x00clean system file").unwrap();
        let rules_file = dir.join("r.yar");
        std::fs::write(
            &rules_file,
            "rule all_pe { meta: score = 100 condition: uint16(0) == 0x5A4D }\n\
             rule weak_pe { meta: score = 40 condition: uint16(0) == 0x5A4D }",
        )
        .unwrap();
        let (rules, _) = signatures::compile(&[rules_file]).unwrap();
        let bad = sanity_check(&rules, std::slice::from_ref(&reference));
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("all_pe"));
    }

    #[test]
    fn version_from_header() {
        let text =
            "/*\n * Name: core \n * Creation Date: 2026-11-29\n */\nrule a { condition: true }";
        assert_eq!(package_version(text).as_deref(), Some("20261129"));
        assert_eq!(package_version("rule a { condition: true }"), None);
    }

    #[test]
    fn unknown_package() {
        assert!(matches!(
            update(Path::new("."), "huge", &mut |_| {}),
            Err(UpdateError::Package(_))
        ));
    }

    #[test]
    fn release_tag_and_digest() {
        let json = br#"{"tag_name":"20261129","assets":[
            {"name":"yara-forge-rules-core.zip","digest":"sha256:ABCD"}]}"#;
        assert_eq!(tag_from_release(json).as_deref(), Some("20261129"));
        assert_eq!(
            digest_from_release(json, "yara-forge-rules-core.zip").as_deref(),
            Some("abcd")
        );
        assert_eq!(
            tag_from_release(br#"{"tag_name":"v2026-11-29"}"#).as_deref(),
            Some("20261129")
        );
        assert!(tag_from_release(b"{}").is_none());
    }

    #[test]
    fn rollback_is_refused() {
        let installed = DbInfo {
            package: "core".into(),
            version: "20261129".into(),
            ..Default::default()
        };
        assert!(check_not_older(Some(&installed), "core", "20261206").is_ok());
        assert!(check_not_older(Some(&installed), "core", "20261129").is_ok());
        assert!(matches!(
            check_not_older(Some(&installed), "core", "20250101"),
            Err(UpdateError::Integrity(_))
        ));
        // Другой пакет или непонятная версия — не сравниваем
        assert!(check_not_older(Some(&installed), "full", "20250101").is_ok());
        assert!(check_not_older(Some(&installed), "core", "unknown").is_ok());
        assert!(check_not_older(None, "core", "20250101").is_ok());
    }

    #[test]
    fn up_to_date_detection() {
        let installed = DbInfo {
            package: "core".into(),
            version: "20261129".into(),
            ..Default::default()
        };
        assert!(is_up_to_date(Some(&installed), "core", Some("20261129")));
        assert!(!is_up_to_date(Some(&installed), "core", Some("20261206")));
        assert!(!is_up_to_date(
            Some(&installed),
            "extended",
            Some("20261129")
        ));
        assert!(!is_up_to_date(Some(&installed), "core", None));
        assert!(!is_up_to_date(None, "core", Some("20261129")));
    }
}
