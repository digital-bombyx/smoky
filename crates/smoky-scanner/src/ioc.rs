//! Загрузка индикаторов компрометации abuse.ch для офлайн-сверки при
//! триаже.
//!
//! - **Feodo Tracker** — IP серверов управления ботнетами, CC0, без ключа.
//! - **ThreatFox** — IP и домены серверов управления за полгода, нужен
//!   бесплатный Auth-Key abuse.ch (тот же, что для MalwareBazaar). Ключ
//!   по правилам abuse.ch передаётся в адресе, поэтому адрес не
//!   логируется.
//!
//! - **MalwareBazaar** — полный список SHA-256 образцов (тот же ключ),
//!   сохраняется отдельно, в `malwarebazaar.bin`, для офлайн-сверки
//!   хэшей при проверке файлов и триаже.
//!
//! Берутся только серверы управления (`botnet_cc`) с высокой
//! уверенностью; адреса и домены больших платформ (GitHub, облака,
//! мессенджеры), на которых вредонос лишь хранит файлы, отбрасываются:
//! иначе совпадало бы обычное посещение этих сайтов.

use crate::update::{agent, UpdateError};
use chrono::Local;
use smoky_core::ioc::{IocInfo, IocSet, IocSource};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

pub const IOC_FILE: &str = "ioc.json";
const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
const THREATFOX_EXPORT: &str = "https://threatfox-api.abuse.ch/v2/files/exports";
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
const MAX_CSV: u64 = 512 * 1024 * 1024;
/// Ниже — слишком много ошибочных записей.
const MIN_CONFIDENCE: u8 = 75;

pub const FEODO: &str = "Feodo Tracker";
pub const THREATFOX: &str = "ThreatFox";
pub const LOLDRIVERS: &str = "LOLDrivers";
pub const MALWAREBAZAAR: &str = "MalwareBazaar";
const MALWAREBAZAAR_EXPORT: &str = "https://mb-api.abuse.ch/v2/files/exports";
/// Меньше — выгрузка явно битая (в полной сотни тысяч хэшей): старый
/// список остаётся.
const MIN_MALWAREBAZAAR: usize = 100_000;
/// Уязвимые и вредоносные драйверы (BYOVD), https://www.loldrivers.io.
const LOLDRIVERS_URL: &str = "https://www.loldrivers.io/api/drivers.json";

/// Платформы, где вредонос часто лежит рядом с миллионами обычных
/// страниц: их домены и поддомены не бывают индикатором сами по себе.
const SHARED_PLATFORMS: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitlab.com",
    "bitbucket.org",
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "blogspot.com",
    "microsoft.com",
    "windows.net",
    "azurewebsites.net",
    "azureedge.net",
    "live.com",
    "office.com",
    "sharepoint.com",
    "onedrive.com",
    "1drv.ms",
    "amazonaws.com",
    "cloudfront.net",
    "cloudflare.com",
    "workers.dev",
    "pages.dev",
    "r2.dev",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "telegram.org",
    "t.me",
    "dropbox.com",
    "dropboxusercontent.com",
    "pastebin.com",
    "mediafire.com",
    "mega.nz",
    "yandex.ru",
    "yandex.net",
    "mail.ru",
    "vk.com",
    "apple.com",
    "icloud.com",
    "facebook.com",
    "fbcdn.net",
    "akamaihd.net",
    "akamaized.net",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
];

/// Домен принадлежит большой платформе.
pub fn shared_platform(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    SHARED_PLATFORMS
        .iter()
        .any(|p| d == *p || d.ends_with(&format!(".{p}")))
}

/// Публичный адрес: частные, локальные и служебные сети индикатором не
/// бывают.
fn public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
        }
        IpAddr::V6(v) => {
            !(v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

/// Разобрать `ipblocklist.json` Feodo Tracker.
pub fn parse_feodo(json: &[u8]) -> Result<Vec<(String, IocInfo)>, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let arr = v.as_array().ok_or("expected a JSON array")?;
    Ok(arr
        .iter()
        .filter_map(|e| {
            let ip = e.get("ip_address")?.as_str()?.trim();
            ip.parse::<IpAddr>().ok().filter(public_ip)?;
            Some((
                ip.to_string(),
                IocInfo {
                    source: FEODO.into(),
                    malware: e
                        .get("malware")
                        .and_then(|m| m.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    threat: "botnet_cc".into(),
                    confidence: 100,
                    port: e
                        .get("port")
                        .and_then(|p| p.as_u64())
                        .and_then(|p| u16::try_from(p).ok()),
                },
            ))
        })
        .collect())
}

/// Разобрать `drivers.json` LOLDrivers: SHA-256 известных образцов
/// драйверов → категория (`vulnerable driver`, `malicious`) и имя файла.
/// Authentihash не берётся: smoky сверяет хэш файла целиком.
pub fn parse_loldrivers(json: &[u8]) -> Result<Vec<(String, IocInfo)>, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let arr = v.as_array().ok_or("expected a JSON array")?;
    let mut out = Vec::new();
    for d in arr {
        let category = d
            .get("Category")
            .and_then(|c| c.as_str())
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let Some(samples) = d.get("KnownVulnerableSamples").and_then(|s| s.as_array()) else {
            continue;
        };
        for smp in samples {
            let Some(sha) = smp
                .get("SHA256")
                .and_then(|h| h.as_str())
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            else {
                continue;
            };
            let name = ["Filename", "OriginalFilename"]
                .iter()
                .find_map(|k| {
                    smp.get(*k)
                        .and_then(|n| n.as_str())
                        .filter(|n| !n.is_empty())
                })
                .unwrap_or_default();
            out.push((
                sha,
                IocInfo {
                    source: LOLDRIVERS.into(),
                    malware: name.to_string(),
                    threat: category.clone(),
                    confidence: 100,
                    port: None,
                },
            ));
        }
    }
    if out.is_empty() {
        return Err("no driver hashes in the LOLDrivers list".into());
    }
    Ok(out)
}

/// Разбить строку CSV ThreatFox: поля в кавычках через запятую (иногда с
/// пробелом после неё), `""` внутри — кавычка.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// Индикаторы ThreatFox из CSV-выгрузки.
#[derive(Debug, Default)]
pub struct ThreatFoxIocs {
    pub ips: Vec<(String, IocInfo)>,
    pub domains: Vec<(String, IocInfo)>,
}

/// Разобрать CSV-выгрузку ThreatFox. Порядок столбцов берётся из
/// закомментированного заголовка; без него — стандартный.
pub fn parse_threatfox_csv(text: &str) -> ThreatFoxIocs {
    let mut cols: Vec<String> = [
        "first_seen_utc",
        "ioc_id",
        "ioc_value",
        "ioc_type",
        "threat_type",
        "fk_malware",
        "malware_alias",
        "malware_printable",
        "last_seen_utc",
        "confidence_level",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut out = ThreatFoxIocs::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if comment.contains("ioc_value") {
                cols = csv_fields(comment.trim());
            }
            continue;
        }
        let f = csv_fields(line);
        let get = |name: &str| {
            cols.iter()
                .position(|c| c == name)
                .and_then(|i| f.get(i))
                .map(String::as_str)
                .unwrap_or_default()
        };
        if get("threat_type") != "botnet_cc" {
            continue;
        }
        let confidence: u8 = get("confidence_level").parse().unwrap_or(0);
        if confidence < MIN_CONFIDENCE {
            continue;
        }
        let info = |port: Option<u16>| IocInfo {
            source: THREATFOX.into(),
            malware: get("malware_printable").to_string(),
            threat: "botnet_cc".into(),
            confidence,
            port,
        };
        let value = get("ioc_value").trim();
        match get("ioc_type") {
            "ip:port" => {
                let (host, port) = match value.rsplit_once(':') {
                    Some((h, p)) => (h.trim_matches(['[', ']']), p.parse().ok()),
                    None => (value, None),
                };
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if public_ip(&ip) {
                        out.ips.push((ip.to_string(), info(port)));
                    }
                }
            }
            "domain" => {
                let d = value.trim_end_matches('.').to_ascii_lowercase();
                if d.contains('.') && !shared_platform(&d) && d.parse::<IpAddr>().is_err() {
                    out.domains.push((d, info(None)));
                }
            }
            _ => {}
        }
    }
    out
}

fn download(agent: &ureq::Agent, url: &str, shown: &str) -> Result<Vec<u8>, UpdateError> {
    let mut resp = agent.get(url).call().map_err(|e| {
        UpdateError::Http(format!("{shown}: {}", redact(&e.to_string(), url, shown)))
    })?;
    resp.body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD)
        .read_to_vec()
        .map_err(|e| UpdateError::Http(format!("{shown}: {}", redact(&e.to_string(), url, shown))))
}

/// Скачать большой файл с докачкой: сервер abuse.ch обрывает ответ
/// примерно через 30 секунд, и на медленной сети полная выгрузка за раз не
/// успевает. Каждая следующая попытка просит остаток (`Range`), `If-Range`
/// с ETag не даёт склеить куски разных версий файла.
fn download_resumable(agent: &ureq::Agent, url: &str, shown: &str) -> Result<Vec<u8>, String> {
    const ATTEMPTS: usize = 10;
    let err =
        |e: &dyn std::fmt::Display| format!("{shown}: {}", redact(&e.to_string(), url, shown));
    let mut data: Vec<u8> = Vec::new();
    let mut total: Option<u64> = None;
    let mut etag: Option<String> = None;
    for _ in 0..ATTEMPTS {
        let mut req = agent.get(url);
        if !data.is_empty() {
            req = req.header("Range", format!("bytes={}-", data.len()));
            if let Some(t) = &etag {
                req = req.header("If-Range", t);
            }
        }
        let mut resp = req.call().map_err(|e| err(&e))?;
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        if resp.status() == 206 {
            // Остаток с того места, где оборвалось
            let start = header("content-range").and_then(|r| {
                r.strip_prefix("bytes ")?
                    .split('-')
                    .next()?
                    .parse::<u64>()
                    .ok()
            });
            if start != Some(data.len() as u64) {
                return Err(format!("{shown}: unexpected Content-Range"));
            }
        } else {
            // Целиком (первая попытка, или файл на сервере сменился)
            data.clear();
            total = header("content-length").and_then(|l| l.parse().ok());
            etag = header("etag");
        }
        if total.is_some_and(|t| t > MAX_DOWNLOAD) {
            return Err(format!("{shown}: the file is too large"));
        }
        let mut reader = resp.body_mut().with_config().limit(MAX_DOWNLOAD).reader();
        let mut buf = vec![0u8; 1 << 16];
        let broken = loop {
            match reader.read(&mut buf) {
                Ok(0) => break None,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(e) => break Some(e),
            }
        };
        match (total, broken) {
            (Some(t), _) if data.len() as u64 >= t => return Ok(data),
            // Без длины полным считается только ответ без обрыва
            (None, None) => return Ok(data),
            (_, Some(_)) | (Some(_), None) => continue,
        }
    }
    Err(format!(
        "{shown}: the download kept breaking off ({} of {} bytes)",
        data.len(),
        total.map_or("?".into(), |t| t.to_string())
    ))
}

/// Убрать адрес с ключом из текста ошибки.
fn redact(text: &str, url: &str, shown: &str) -> String {
    text.replace(url, shown)
}

/// CSV из zip-выгрузки ThreatFox (с пределом распаковки).
fn csv_from_zip(zip_bytes: &[u8]) -> Result<String, String> {
    text_from_zip(zip_bytes, ".csv")
}

/// Первый файл с расширением `ext` из ZIP как текст.
fn text_from_zip(zip_bytes: &[u8], ext: &str) -> Result<String, String> {
    let mut zip =
        zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(|e| e.to_string())?;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().map(|n| n.to_ascii_lowercase()).unwrap_or_default();
        if !name.ends_with(ext) {
            continue;
        }
        let mut bytes = Vec::new();
        (&mut f)
            .take(MAX_CSV + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_CSV {
            return Err(format!("{ext} file is too large"));
        }
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    Err(format!("no {ext} file in the archive"))
}

/// Скачать полный список хэшей MalwareBazaar и сохранить в `dir`.
/// Возвращает число хэшей; при ошибке старый список не трогается.
fn update_malwarebazaar(agent: &ureq::Agent, dir: &Path, key: &str) -> Result<usize, String> {
    let url = format!("{MALWAREBAZAAR_EXPORT}/{key}/sha256_full.txt.zip");
    let shown = format!("{MALWAREBAZAAR_EXPORT}/<key>/sha256_full.txt.zip");
    let zip = download_resumable(agent, &url, &shown)?;
    let list = smoky_core::hashdb::parse_list(&text_from_zip(&zip, ".txt")?);
    check_malwarebazaar_count(list.len())?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(smoky_core::hashdb::FILE);
    crate::store::write_atomic(&path, &smoky_core::hashdb::encode(&list))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(list.len())
}

fn check_malwarebazaar_count(n: usize) -> Result<(), String> {
    if n < MIN_MALWAREBAZAAR {
        return Err(format!(
            "only {n} hashes in the download, the previous list is kept"
        ));
    }
    Ok(())
}

/// Ключ abuse.ch выглядит как набор букв и цифр: всё остальное в адрес
/// не подставляем.
fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Загрузить набор из каталога; нет файла или битый — пустой.
pub fn load(dir: &Path) -> IocSet {
    std::fs::read(dir.join(IOC_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Результат одного фида: адреса и домены или ошибка.
pub type FeedResult = Result<Feed, String>;

/// Индикаторы одного фида.
#[derive(Debug, Default)]
pub struct Feed {
    pub ips: Vec<(String, IocInfo)>,
    pub domains: Vec<(String, IocInfo)>,
    /// SHA-256 драйверов (LOLDrivers).
    pub drivers: Vec<(String, IocInfo)>,
}

/// Собрать новый набор: по каждому фиду — свежие данные, а если фид не
/// скачался — его записи из прошлого набора.
pub fn merge(old: &IocSet, fresh: Vec<(&str, FeedResult)>) -> IocSet {
    let mut set = IocSet {
        updated: Some(Local::now()),
        ..Default::default()
    };
    for (name, res) in fresh {
        match res {
            Ok(feed) => {
                let count = feed.ips.len() + feed.domains.len() + feed.drivers.len();
                for (k, v) in feed.ips {
                    set.ips.entry(k).or_insert(v);
                }
                for (k, v) in feed.domains {
                    set.domains.entry(k).or_insert(v);
                }
                for (k, v) in feed.drivers {
                    set.drivers.entry(k).or_insert(v);
                }
                set.sources.push(IocSource {
                    name: name.into(),
                    count,
                    error: String::new(),
                });
            }
            Err(error) => {
                let mut count = 0;
                for (k, v) in old.ips.iter().filter(|(_, v)| v.source == name) {
                    set.ips.entry(k.clone()).or_insert_with(|| v.clone());
                    count += 1;
                }
                for (k, v) in old.domains.iter().filter(|(_, v)| v.source == name) {
                    set.domains.entry(k.clone()).or_insert_with(|| v.clone());
                    count += 1;
                }
                for (k, v) in old.drivers.iter().filter(|(_, v)| v.source == name) {
                    set.drivers.entry(k.clone()).or_insert_with(|| v.clone());
                    count += 1;
                }
                set.sources.push(IocSource {
                    name: name.into(),
                    count,
                    error,
                });
            }
        }
    }
    set
}

/// Скачать фиды и сохранить набор в `dir`. `abuse_key` — Auth-Key
/// abuse.ch; без него — только Feodo Tracker.
pub fn update(
    dir: &Path,
    abuse_key: Option<&str>,
    log: &mut dyn FnMut(&str),
) -> Result<IocSet, UpdateError> {
    let agent = agent();
    let old = load(dir);
    let mut fresh = Vec::new();
    let mut malwarebazaar: Option<Result<usize, String>> = None;

    log("IOC: Feodo Tracker...");
    let feodo = download(&agent, FEODO_URL, FEODO_URL)
        .map_err(|e| e.to_string())
        .and_then(|b| parse_feodo(&b))
        .map(|ips| Feed {
            ips,
            ..Default::default()
        });
    fresh.push((FEODO, feodo));

    match abuse_key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(key) if valid_key(key) => {
            log("IOC: ThreatFox...");
            let url = format!("{THREATFOX_EXPORT}/{key}/full.csv.zip");
            let shown = format!("{THREATFOX_EXPORT}/<key>/full.csv.zip");
            let tf = download(&agent, &url, &shown)
                .map_err(|e| e.to_string())
                .and_then(|b| csv_from_zip(&b))
                .map(|csv| {
                    let t = parse_threatfox_csv(&csv);
                    Feed {
                        ips: t.ips,
                        domains: t.domains,
                        ..Default::default()
                    }
                });
            fresh.push((THREATFOX, tf));
            log("IOC: MalwareBazaar...");
            malwarebazaar = Some(update_malwarebazaar(&agent, dir, key));
        }
        Some(_) => fresh.push((
            THREATFOX,
            Err("the abuse.ch key has unexpected characters".into()),
        )),
        None => log("IOC: ThreatFox и MalwareBazaar пропущены — нет ключа abuse.ch"),
    }

    log("IOC: LOLDrivers...");
    let lol = download(&agent, LOLDRIVERS_URL, LOLDRIVERS_URL)
        .map_err(|e| e.to_string())
        .and_then(|b| parse_loldrivers(&b))
        .map(|drivers| Feed {
            drivers,
            ..Default::default()
        });
    fresh.push((LOLDRIVERS, lol));

    let mut set = merge(&old, fresh);
    // Список хэшей лежит в своём файле; в наборе — только его состояние
    if let Some(res) = malwarebazaar {
        let (count, error) = match res {
            Ok(n) => (n, String::new()),
            Err(e) => (
                smoky_core::hashdb::HashDb::open(&dir.join(smoky_core::hashdb::FILE))
                    .map_or(0, |d| d.len() as usize),
                e,
            ),
        };
        set.sources.push(IocSource {
            name: MALWAREBAZAAR.into(),
            count,
            error,
        });
    }
    for s in &set.sources {
        if s.error.is_empty() {
            log(&format!("IOC: {} — {} индикаторов", s.name, s.count));
        } else {
            log(&format!("IOC: {} — ошибка: {}", s.name, s.error));
        }
    }
    if set.sources.iter().all(|s| !s.error.is_empty()) {
        return Err(UpdateError::Http(
            set.sources
                .iter()
                .map(|s| format!("{}: {}", s.name, s.error))
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| UpdateError::Io(dir.to_path_buf(), e))?;
    let json = serde_json::to_vec(&set).expect("serializable");
    let path = dir.join(IOC_FILE);
    crate::store::write_atomic(&path, &json).map_err(|e| UpdateError::Io(path, e))?;
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = r#"################################################################
# ThreatFox IOCs: full data dump (CSV)                         #
################################################################
#
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
"2026-11-01 10:00:00", "1", "45.155.205.10:443", "ip:port", "botnet_cc", "win.cobalt_strike", "Agentemis", "Cobalt Strike", "", "100", "", "CobaltStrike", "0", "abuse_ch"
"2026-11-01 10:00:00", "2", "c2.evil-example.net", "domain", "botnet_cc", "win.asyncrat", "", "AsyncRAT", "", "75", "", "", "0", "x"
"2026-11-01 10:00:00", "3", "low.evil-example.net", "domain", "botnet_cc", "win.x", "", "X", "", "50", "", "", "0", "x"
"2026-11-01 10:00:00", "4", "payload.evil-example.net", "domain", "payload_delivery", "win.x", "", "X", "", "100", "", "", "0", "x"
"2026-11-01 10:00:00", "5", "raw.githubusercontent.com", "domain", "botnet_cc", "win.x", "", "X", "", "100", "", "", "0", "x"
"2026-11-01 10:00:00", "6", "192.168.1.5:80", "ip:port", "botnet_cc", "win.x", "", "X", "", "100", "", "", "0", "x"
"2026-11-01 10:00:00", "7", "http://45.155.205.11/x", "url", "botnet_cc", "win.x", "", "X", "", "100", "", "", "0", "x"
"2026-11-01 10:00:00", "8", "a, ""quoted"".evil-example.org", "domain", "botnet_cc", "win.x", "", "Quoted, Inc", "", "100", "", "", "0", "x"
"#;

    #[test]
    fn threatfox_csv() {
        let t = parse_threatfox_csv(CSV);
        assert_eq!(t.ips.len(), 1, "{:?}", t.ips);
        assert_eq!(t.ips[0].0, "45.155.205.10");
        assert_eq!(t.ips[0].1.port, Some(443));
        assert_eq!(t.ips[0].1.malware, "Cobalt Strike");
        let names: Vec<&str> = t.domains.iter().map(|d| d.0.as_str()).collect();
        assert_eq!(
            names,
            ["c2.evil-example.net", "a, \"quoted\".evil-example.org"]
        );
        assert_eq!(t.domains[1].1.malware, "Quoted, Inc");
    }

    #[test]
    fn feodo_json() {
        let j =
            br#"[{"ip_address":"45.155.205.20","port":8080,"status":"online","malware":"QakBot"},
                     {"ip_address":"10.0.0.1","port":80,"malware":"X"},
                     {"ip_address":"nonsense"}]"#;
        let ips = parse_feodo(j).unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].1.port, Some(8080));
        assert_eq!(ips[0].1.malware, "QakBot");
        assert!(parse_feodo(b"{}").is_err());
    }

    #[test]
    fn failed_feed_keeps_old_entries() {
        let mut old = IocSet::default();
        old.ips.insert(
            "45.155.205.1".into(),
            IocInfo {
                source: THREATFOX.into(),
                ..Default::default()
            },
        );
        old.ips.insert(
            "45.155.205.2".into(),
            IocInfo {
                source: FEODO.into(),
                ..Default::default()
            },
        );
        let fresh_ip = (
            "45.155.205.3".to_string(),
            IocInfo {
                source: FEODO.into(),
                ..Default::default()
            },
        );
        let set = merge(
            &old,
            vec![
                (
                    FEODO,
                    Ok(Feed {
                        ips: vec![fresh_ip],
                        ..Default::default()
                    }),
                ),
                (THREATFOX, Err("403".into())),
            ],
        );
        // Свежий Feodo заменил старый, старый ThreatFox сохранился
        assert!(set.ips.contains_key("45.155.205.3"));
        assert!(!set.ips.contains_key("45.155.205.2"));
        assert!(set.ips.contains_key("45.155.205.1"));
        assert_eq!(set.sources[1].error, "403");
        assert_eq!(set.sources[1].count, 1);
    }

    #[test]
    fn loldrivers_json() {
        let sha = "a".repeat(64);
        let j = format!(
            r#"[{{"Id":"1","Category":"vulnerable driver","KnownVulnerableSamples":[
                {{"Filename":"RTCore64.sys","SHA256":"{}","Authentihash":{{"SHA256":"{}"}}}},
                {{"Filename":"x.sys","SHA256":""}}]}},
               {{"Category":"malicious","KnownVulnerableSamples":[{{"OriginalFilename":"evil.sys","SHA256":"{}"}}]}},
               {{"Category":"vulnerable driver"}}]"#,
            sha.to_uppercase(),
            "b".repeat(64),
            "c".repeat(64)
        );
        let d = parse_loldrivers(j.as_bytes()).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].0, sha);
        assert_eq!(d[0].1.malware, "RTCore64.sys");
        assert_eq!(d[0].1.threat, "vulnerable driver");
        assert_eq!(d[1].1.threat, "malicious");
        assert!(parse_loldrivers(b"[]").is_err());
    }

    #[test]
    fn platforms_and_keys() {
        assert!(shared_platform("raw.githubusercontent.com"));
        assert!(shared_platform("GitHub.com."));
        assert!(!shared_platform("notgithub.com"));
        assert!(!shared_platform("evil.duckdns.org"));
        assert!(valid_key("abcDEF123"));
        assert!(!valid_key("abc/../x"));
        assert!(!valid_key(""));
    }

    #[test]
    fn redacts_key() {
        let url = "https://x/exports/SECRET/full.csv.zip";
        assert!(!redact(
            &format!("error at {url}"),
            url,
            "https://x/exports/<key>/full.csv.zip"
        )
        .contains("SECRET"));
    }

    #[test]
    fn malwarebazaar_list_too_small_is_rejected() {
        assert!(check_malwarebazaar_count(5).is_err());
        assert!(check_malwarebazaar_count(MIN_MALWAREBAZAAR).is_ok());
    }
}
