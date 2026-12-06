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
const MAX_ZIP: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("неизвестный пакет {0}: допустимы core, extended, full")]
    Package(String),
    #[error("сеть: {0}")]
    Http(String),
    #[error("архив: {0}")]
    Zip(String),
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error(transparent)]
    Db(#[from] signatures::DbError),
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
    ureq::Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(provider)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_global(Some(std::time::Duration::from_secs(120)))
        .user_agent(concat!("smoky/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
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
            let mut text = String::new();
            f.read_to_string(&mut text)
                .map_err(|e| UpdateError::Zip(e.to_string()))?;
            return Ok(text);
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
    std::fs::write(path, data).map_err(|e| UpdateError::Io(path.to_path_buf(), e))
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
    let zip_bytes = get(&agent, &format!("{REPO}/latest/download/{asset_name}"))?;
    let sha256 = hex::encode(Sha256::digest(&zip_bytes));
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
    let staging = dir.join(".staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| UpdateError::Io(staging.clone(), e))?;
    let staged = staging.join(signatures::FORGE_FILE);
    crate::store::write(&staged, rules_text.as_bytes())
        .map_err(|e| UpdateError::Io(staged.clone(), e))?;
    let (rules, sources) = signatures::compile(std::slice::from_ref(&staged))?;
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
