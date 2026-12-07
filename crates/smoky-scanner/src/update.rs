//! Обновление базы: последний релиз YARA Forge с GitHub.
//!
//! Пакеты: `core` (≈5 тыс. правил, мало ложных срабатываний), `extended`
//! и `full` (больше правил, больше шума). Новый пакет сначала
//! компилируется во временном каталоге и только потом заменяет старый —
//! битая загрузка не ломает рабочую базу.

use crate::signatures::{self, DbInfo, SignatureDb};
use chrono::Local;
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

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("неизвестный пакет {0}: допустимы core, extended, full")]
    Package(String),
    #[error("сеть: {0}")]
    Http(String),
    #[error("архив: {0}")]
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
    cfg.build().into()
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

fn get(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, UpdateError> {
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))?;
    resp.body_mut()
        .with_config()
        .limit(MAX_ZIP)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{url}: {e}")))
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
    Err(UpdateError::Zip(format!("в архиве нет {wanted}")))
}

/// Итог обновления.
pub struct Updated {
    pub info: DbInfo,
    pub rule_count: usize,
    pub sources: Vec<signatures::SourceReport>,
}

fn write(path: &Path, data: &[u8]) -> Result<(), UpdateError> {
    crate::store::write_atomic(path, data).map_err(|e| UpdateError::Io(path.to_path_buf(), e))
}

/// SHA-256 ассета из API релизов GitHub (поле `digest`, `sha256:…`).
/// `Ok(None)` — GitHub не опубликовал хэш для этого ассета.
fn published_digest(agent: &ureq::Agent, asset_name: &str) -> Result<Option<String>, UpdateError> {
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
    Ok(digest_from_release(&body, asset_name))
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

/// Скачать пакет и установить его в `dir`.
pub fn update(
    dir: &Path,
    package: &str,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, UpdateError> {
    if !PACKAGES.contains(&package) {
        return Err(UpdateError::Package(package.into()));
    }
    let agent = agent();

    let asset_name = format!("yara-forge-rules-{package}.zip");
    log(&format!("Скачиваю {asset_name}..."));
    // Хэш берём из API релизов отдельным запросом и сверяем со скачанным:
    // подмена или порча архива на CDN не пройдёт
    let expected = published_digest(&agent, &asset_name)?;
    let zip_bytes = get(&agent, &format!("{REPO}/latest/download/{asset_name}"))?;
    let sha256 = hex::encode(Sha256::digest(&zip_bytes));
    match &expected {
        Some(e) if *e != sha256 => {
            return Err(UpdateError::Integrity(format!(
                "{asset_name}: sha256 {sha256}, published {e}"
            )))
        }
        Some(_) => log("SHA-256 совпадает с опубликованным в релизе"),
        None => log("Релиз не публикует SHA-256 ассета — проверяю контрольными файлами"),
    }
    let rules_text = extract_rules(&zip_bytes, package)?;
    let version = package_version(&rules_text).unwrap_or_else(|| "unknown".into());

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

/// Проверить и установить текст правил в каталог базы.
pub fn install(
    dir: &Path,
    rules_text: &str,
    info: DbInfo,
    log: &mut dyn FnMut(&str),
) -> Result<Updated, UpdateError> {
    log("Компилирую правила...");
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
