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
//! - **CSCB** — сертификаты, которыми подписывали вредоносы (тот же ключ):
//!   подпись таким сертификатом больше не считается доверенной.
//! - **URLhaus** — адреса, с которых раздавали вредоносы за последние 30
//!   дней (тот же ключ): сверяются с тем, откуда скачаны программы, и с
//!   адресами в командах.
//!
//! Из ThreatFox и Feodo Tracker берутся только серверы управления (`botnet_cc`) с высокой
//! уверенностью; адреса и домены больших платформ (GitHub, облака,
//! мессенджеры), на которых вредонос лишь хранит файлы, отбрасываются:
//! иначе совпадало бы обычное посещение этих сайтов.

use crate::update::{
    agent, content_length, keyed_agent, read_body, refuse_redirect, tr, Progress, UpdateError,
};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use smoky_core::ioc::{split_url, IocInfo, IocSet, IocSource, UrlHost};
use std::collections::HashMap;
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
pub const CSCB: &str = "abuse.ch CSCB";
/// API MalwareBazaar; блок-лист сертификатов — запрос `get_cscb`.
const MALWAREBAZAAR_API: &str = "https://mb-api.abuse.ch/api/v1/";
pub const URLHAUS: &str = "URLhaus";
const URLHAUS_EXPORT: &str = "https://urlhaus-api.abuse.ch/v2/files/exports";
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

/// Ещё площадки, где файлы выкладывает кто угодно. Для URLhaus: сам сайт
/// ничего не значит, сравнивается только полный адрес. На ThreatFox не
/// влияет — там поддомен такой площадки бывает сервером управления.
const FILE_PLATFORMS: &[&str] = &[
    "archive.org",
    "sourceforge.net",
    "jsdelivr.net",
    "unpkg.com",
    "npmjs.org",
    "npmjs.com",
    "pythonhosted.org",
    "nuget.org",
    "huggingface.co",
    "codeberg.org",
    "gitee.com",
    "gofile.io",
    "catbox.moe",
    "pixeldrain.com",
    "wetransfer.com",
    "4shared.com",
    "sendspace.com",
    "box.com",
    "filebin.net",
    "transfer.sh",
    "file.io",
    "paste.ee",
    "rentry.co",
    "imgur.com",
    "ibb.co",
    "imagekit.io",
    "cloudinary.com",
    "wixstatic.com",
    "wordpress.com",
    "weebly.com",
    "notion.so",
    "notion.site",
    "slack.com",
    "slack-files.com",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "supabase.co",
    "backblazeb2.com",
    "digitaloceanspaces.com",
    "aliyuncs.com",
    "myqcloud.com",
    "yandexcloud.net",
    "b-cdn.net",
    "fastly.net",
    "adobe.com",
];

fn file_platform(host: &str) -> bool {
    shared_platform(host)
        || FILE_PLATFORMS
            .iter()
            .any(|p| host == *p || host.ends_with(&format!(".{p}")))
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

/// Разобрать ответ `get_cscb`: сертификаты, у которых отпечаток — SHA-256.
pub fn parse_cscb(json: &[u8]) -> Result<Vec<(String, IocInfo)>, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    if let Some(st) = v.get("query_status").and_then(|s| s.as_str()) {
        if st != "ok" {
            return Err(format!("the API answered: {st}"));
        }
    }
    let list = v
        .get("data")
        .unwrap_or(&v)
        .as_array()
        .ok_or("unexpected answer format")?;
    let mut out = Vec::new();
    for c in list {
        let get = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or_default().trim();
        let sha = get("thumbprint").to_ascii_lowercase();
        let delisted = c.get("cscb_listed").and_then(|x| x.as_bool()) == Some(false);
        if delisted || smoky_core::hashdb::parse_hex(&sha).is_none() {
            continue;
        }
        out.push((
            sha,
            IocInfo {
                source: CSCB.into(),
                malware: get("cscb_reason").to_string(),
                threat: "code_signing".into(),
                confidence: 100,
                port: None,
            },
        ));
    }
    if out.is_empty() {
        return Err("no certificates in the answer".into());
    }
    Ok(out)
}

/// Разобрать CSV-выгрузку URLhaus: адреса, сгруппированные по сайтам.
/// Порядок столбцов — из закомментированного заголовка.
pub fn parse_urlhaus_csv(text: &str) -> Result<HashMap<String, UrlHost>, String> {
    let mut cols: Vec<String> = [
        "id",
        "dateadded",
        "url",
        "url_status",
        "last_online",
        "threat",
        "tags",
        "urlhaus_link",
        "reporter",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut out: HashMap<String, UrlHost> = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if comment.contains("url_status") {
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
        let url = get("url");
        if !url.contains("://") {
            continue;
        }
        let Some((host, tail)) = split_url(url) else {
            continue;
        };
        if host.parse::<IpAddr>().is_ok_and(|ip| !public_ip(&ip)) {
            continue;
        }
        let shared = file_platform(&host);
        let e = out.entry(host).or_default();
        e.shared = shared;
        e.online |= get("url_status") == "online";
        for tag in get("tags").split(',').map(str::trim) {
            // Меток на сайт немного: длинный хвост в отчёте не нужен
            if !tag.is_empty()
                && tag != "None"
                && e.tags.len() < 80
                && !e.tags.split(", ").any(|t| t == tag)
            {
                if !e.tags.is_empty() {
                    e.tags.push_str(", ");
                }
                e.tags.push_str(tag);
            }
        }
        e.urls.push(tail);
    }
    for h in out.values_mut() {
        h.urls.sort_unstable();
        h.urls.dedup();
    }
    if out.is_empty() {
        return Err("no addresses in the download".into());
    }
    Ok(out)
}

/// Блок-лист сертификатов через API MalwareBazaar. Ключ — в заголовке.
fn fetch_cscb(key: &str) -> Result<Vec<(String, IocInfo)>, String> {
    let resp = keyed_agent()
        .post(MALWAREBAZAAR_API)
        .header("Auth-Key", key)
        .send_form([("query", "get_cscb")]);
    let mut resp = refuse_redirect(resp).map_err(|e| format!("{MALWAREBAZAAR_API}: {e}"))?;
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD)
        .read_to_vec()
        .map_err(|e| format!("{MALWAREBAZAAR_API}: {e}"))?;
    parse_cscb(&body)
}

fn download(
    agent: &ureq::Agent,
    url: &str,
    shown: &str,
    mut progress: Progress<'_>,
) -> Result<Vec<u8>, UpdateError> {
    let err = |e: &dyn std::fmt::Display| {
        UpdateError::Http(format!("{shown}: {}", redact(&e.to_string(), url, shown)))
    };
    let mut resp = agent.get(url).call().map_err(|e| err(&e))?;
    let total = content_length(&resp);
    let mut data = Vec::new();
    read_body(&mut resp, MAX_DOWNLOAD, total, &mut data, &mut progress).map_err(|e| err(&e))?;
    Ok(data)
}

/// Скачать большой файл с докачкой: сервер abuse.ch обрывает ответ
/// примерно через 30 секунд, и на медленной сети полная выгрузка за раз не
/// успевает. Каждая следующая попытка просит остаток (`Range`), `If-Range`
/// с ETag не даёт склеить куски разных версий файла.
fn download_resumable(
    agent: &ureq::Agent,
    url: &str,
    shown: &str,
    mut progress: Progress<'_>,
) -> Result<Vec<u8>, String> {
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
        let broken = read_body(&mut resp, MAX_DOWNLOAD, total, &mut data, &mut progress).err();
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

/// Скачать большой построчный список с докачкой, даже если сервер обновил
/// его посреди загрузки. Выгрузку URLhaus (80 МБ) пересобирают каждые
/// 10–15 минут, и на медленной сети докачка только той же версии начинала
/// бы сначала без конца. Новые строки добавляются в начало, поэтому
/// остаток берётся из новой версии с прежнего места, с запасом `overlap`:
/// повторы строк убирает разбор, неполные строки на стыке выбрасываются.
/// Самое новое из второй версии придёт со следующим обновлением.
fn download_lines(
    agent: &ureq::Agent,
    url: &str,
    shown: &str,
    overlap: u64,
    mut progress: Progress<'_>,
) -> Result<Vec<u8>, String> {
    const ATTEMPTS: usize = 15;
    let err =
        |e: &dyn std::fmt::Display| format!("{shown}: {}", redact(&e.to_string(), url, shown));
    let mut data: Vec<u8> = Vec::new();
    // Сколько байт файла на сервере уже пройдено
    let mut pos: u64 = 0;
    let mut total: Option<u64> = None;
    for _ in 0..ATTEMPTS {
        let from = pos.saturating_sub(overlap);
        let mut req = agent.get(url);
        if from > 0 {
            req = req.header("Range", format!("bytes={from}-"));
        }
        let mut resp = match req.call() {
            // Новая версия короче: дочитывать нечего
            Err(ureq::Error::StatusCode(416)) if from > 0 => return Ok(data),
            r => r.map_err(|e| err(&e))?,
        };
        let partial = resp.status() == 206;
        if partial {
            let range = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .and_then(|r| r.strip_prefix("bytes ")?.split_once('/'))
                .and_then(|(r, t)| Some((r.split('-').next()?.parse::<u64>().ok()?, t)));
            let Some((start, size)) = range.filter(|(s, _)| *s == from) else {
                return Err(format!("{shown}: unexpected Content-Range"));
            };
            pos = start;
            total = size.parse().ok();
            // Строка, на которой оборвалось
            let whole = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            data.truncate(whole);
        } else {
            data.clear();
            pos = 0;
            total = content_length(&resp);
        }
        if total.is_some_and(|t| t > MAX_DOWNLOAD) {
            return Err(format!("{shown}: the file is too large"));
        }
        let had = data.len();
        // Ход считается по месту в файле, а не по байтам с запасом
        progress.shift = pos as i64 - had as i64;
        let broken = read_body(&mut resp, MAX_DOWNLOAD, total, &mut data, &mut progress).err();
        pos += (data.len() - had) as u64;
        if partial {
            // Остаток начинается с середины строки
            let cut = data[had..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(data.len(), |i| had + i + 1);
            data.drain(had..cut);
        }
        match (total, broken) {
            (Some(t), _) if pos >= t => return Ok(data),
            (None, None) => return Ok(data),
            _ => continue,
        }
    }
    Err(format!(
        "{shown}: the download kept breaking off ({pos} of {} bytes)",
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
fn update_malwarebazaar(
    agent: &ureq::Agent,
    dir: &Path,
    key: &str,
    log: &mut dyn FnMut(&str),
) -> Result<usize, String> {
    let url = format!("{MALWAREBAZAAR_EXPORT}/{key}/sha256_full.txt.zip");
    let shown = format!("{MALWAREBAZAAR_EXPORT}/<key>/sha256_full.txt.zip");
    let zip = download_resumable(agent, &url, &shown, Progress::new(MALWAREBAZAAR, log))?;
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
    /// SHA-256 сертификатов (CSCB).
    pub certs: Vec<(String, IocInfo)>,
    /// Сайты и адреса (URLhaus).
    pub url_hosts: HashMap<String, UrlHost>,
}

fn url_count(hosts: &HashMap<String, UrlHost>) -> usize {
    hosts.values().map(|h| h.urls.len()).sum()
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
                let count = feed.ips.len()
                    + feed.domains.len()
                    + feed.drivers.len()
                    + feed.certs.len()
                    + url_count(&feed.url_hosts);
                set.certs.extend(feed.certs);
                set.url_hosts.extend(feed.url_hosts);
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
                // Эти два списка — каждый из одного фида
                if name == CSCB {
                    set.certs = old.certs.clone();
                    count = set.certs.len();
                }
                if name == URLHAUS {
                    set.url_hosts = old.url_hosts.clone();
                    count = url_count(&set.url_hosts);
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

/// Ошибка вместо запроса, если ключ не похож на ключ.
const BAD_KEY: &str = "the abuse.ch key has unexpected characters";

/// Неверный ключ: ни один список по ключу не скачать, прежние остаются.
fn bad_key_feeds() -> Vec<(&'static str, FeedResult)> {
    [THREATFOX, URLHAUS, CSCB]
        .map(|name| (name, Err(BAD_KEY.to_string())))
        .into()
}

/// Чем вызваны ошибки списков по ключу.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AbuseProblem {
    /// abuse.ch не принял ключ.
    Key,
    /// Скачивали слишком часто.
    Wait,
}

/// Что не так со списками abuse.ch: голый код ответа ни о чём не говорит.
/// CSCB здесь не помощник: он скачивается и с неверным ключом.
pub fn abuse_problems(sources: &[IocSource]) -> Vec<AbuseProblem> {
    let failed = |codes: &[&str]| {
        sources
            .iter()
            .filter(|s| [THREATFOX, URLHAUS, CSCB, MALWAREBAZAAR].contains(&s.name.as_str()))
            .any(|s| codes.iter().any(|c| s.error.ends_with(c)))
    };
    let mut out = Vec::new();
    if failed(&["http status: 401", "http status: 403", BAD_KEY]) {
        out.push(AbuseProblem::Key);
    }
    if failed(&["http status: 429"]) {
        out.push(AbuseProblem::Wait);
    }
    out
}

/// Состояние списков для окна: лежит рядом с набором и обновляется, даже
/// если ничего не скачалось (сам набор тогда остаётся прежним).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IocStatus {
    /// Когда списки скачаны; `None` — не скачаны.
    #[serde(default)]
    pub updated: Option<DateTime<Local>>,
    /// Последняя попытка обновить.
    #[serde(default)]
    pub attempted: Option<DateTime<Local>>,
    #[serde(default)]
    pub sources: Vec<IocSource>,
}

const STATUS_FILE: &str = "ioc-status.json";

fn save_status(dir: &Path, status: &IocStatus) {
    let _ = std::fs::create_dir_all(dir);
    if let Ok(json) = serde_json::to_vec(status) {
        let _ = crate::store::write_atomic(&dir.join(STATUS_FILE), &json);
    }
}

/// Состояние списков abuse.ch. Списки прежней версии smoky — без файла
/// состояния: оно берётся из самого набора.
pub fn status(dir: &Path) -> IocStatus {
    let saved: Option<IocStatus> = std::fs::read(dir.join(STATUS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    match saved {
        Some(s) if dir.join(IOC_FILE).is_file() => s,
        Some(s) => IocStatus { updated: None, ..s },
        None => {
            let set = load(dir);
            IocStatus {
                updated: set.updated,
                attempted: set.updated,
                sources: set.sources,
            }
        }
    }
}

/// Что делать с ошибками abuse.ch — для командной строки и журнала.
fn abuse_hints(sources: &[IocSource]) -> Vec<&'static str> {
    let problems = abuse_problems(sources);
    let mut out = Vec::new();
    if problems.contains(&AbuseProblem::Key) {
        out.push(tr(
            "abuse.ch rejected the key. Check the Auth-Key in the smoky settings (Online check)",
            "abuse.ch не принял ключ. Проверьте Auth-Key в настройках smoky («Онлайн-проверка»): \
             скопируйте его заново на https://auth.abuse.ch. Если ключ верный, попробуйте задать \
             прокси в настройках («Сеть»)",
        ));
    }
    if problems.contains(&AbuseProblem::Wait) {
        out.push(tr(
            "abuse.ch asks to wait: the lists were downloaded too often. The previous lists are kept",
            "abuse.ch просит подождать: списки скачивали слишком часто. Прежние списки \
             сохранены, повторите позже",
        ));
    }
    out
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
    let feodo = download(&agent, FEODO_URL, FEODO_URL, Progress::new(FEODO, log))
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
            let tf = download(&agent, &url, &shown, Progress::new(THREATFOX, log))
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
            log("IOC: URLhaus...");
            let url = format!("{URLHAUS_EXPORT}/{key}/recent.csv");
            let shown = format!("{URLHAUS_EXPORT}/<key>/recent.csv");
            let uh = download_lines(&agent, &url, &shown, 1 << 16, Progress::new(URLHAUS, log))
                .and_then(|b| parse_urlhaus_csv(&String::from_utf8_lossy(&b)))
                .map(|url_hosts| Feed {
                    url_hosts,
                    ..Default::default()
                });
            fresh.push((URLHAUS, uh));
            log("IOC: abuse.ch CSCB...");
            let cscb = fetch_cscb(key).map(|certs| Feed {
                certs,
                ..Default::default()
            });
            fresh.push((CSCB, cscb));
            log("IOC: MalwareBazaar...");
            malwarebazaar = Some(update_malwarebazaar(&agent, dir, key, log));
        }
        Some(_) => {
            fresh.extend(bad_key_feeds());
            malwarebazaar = Some(Err(BAD_KEY.into()));
        }
        None => log(tr(
            "IOC: ThreatFox, URLhaus, CSCB and MalwareBazaar skipped, no abuse.ch key",
            "IOC: ThreatFox, URLhaus, CSCB и MalwareBazaar пропущены — нет ключа abuse.ch",
        )),
    }

    log("IOC: LOLDrivers...");
    let lol = download(
        &agent,
        LOLDRIVERS_URL,
        LOLDRIVERS_URL,
        Progress::new(LOLDRIVERS, log),
    )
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
            log(&tr(
                format!("IOC: {}: {} indicators", s.name, s.count),
                format!("IOC: {} — {} индикаторов", s.name, s.count),
            ));
        } else {
            log(&tr(
                format!("IOC: {}: error: {}", s.name, s.error),
                format!("IOC: {} — ошибка: {}", s.name, s.error),
            ));
        }
    }
    for hint in abuse_hints(&set.sources) {
        log(&format!("IOC: {hint}"));
    }
    let mut status = IocStatus {
        updated: old.updated,
        attempted: Some(Local::now()),
        sources: set.sources.clone(),
    };
    if set.sources.iter().all(|s| !s.error.is_empty()) {
        save_status(dir, &status);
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
    status.updated = set.updated;
    save_status(dir, &status);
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
    fn cscb_json() {
        let sha = "E7241394097402BF9E32C87CADA4BA5E0D1E9923F028683713C2F339F6F59FA9";
        let j = format!(
            r#"{{"query_status":"ok","data":[
                {{"thumbprint":"{sha}","thumbprint_algorithm":"SHA256","subject_cn":"Elite Web Development Ltd.",
                  "cscb_listed":true,"cscb_reason":"CobaltStrike"}},
                {{"thumbprint":"{}","cscb_listed":false,"cscb_reason":"X"}},
                {{"thumbprint":"abcd","cscb_listed":true,"cscb_reason":"X"}}]}}"#,
            "a".repeat(64)
        );
        let c = parse_cscb(j.as_bytes()).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, sha.to_lowercase());
        assert_eq!(c[0].1.malware, "CobaltStrike");
        let e = parse_cscb(br#"{"query_status":"unknown_auth_key"}"#).unwrap_err();
        assert!(e.contains("unknown_auth_key"));
        assert!(parse_cscb(br#"{"query_status":"ok","data":[]}"#).is_err());
    }

    #[test]
    fn list_download_survives_a_new_version() {
        use std::io::{Read, Write};
        let line = |n: u32| format!("line {n:04}\n");
        let v1: String = (0..100).rev().map(line).collect();
        // Вторая версия: пять новых строк сверху, две старые ушли снизу
        let v2: String = (2..105).rev().map(line).collect();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            // (версия, сколько отдать до обрыва)
            for (text, give) in [(&v1, 433), (&v2, 205), (&v2, usize::MAX)] {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let from = req
                    .split_once("range: bytes=")
                    .and_then(|(_, r)| r.split('-').next()?.parse::<usize>().ok());
                let body = &text[from.unwrap_or(0)..];
                let head = match from {
                    Some(f) => format!(
                        "206 Partial Content\r\nContent-Range: bytes {f}-{}/{}",
                        text.len() - 1,
                        text.len()
                    ),
                    None => "200 OK".into(),
                };
                let sent = &body[..give.min(body.len())];
                let len = body.len();
                write!(
                    s,
                    "HTTP/1.1 {head}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{sent}"
                )
                .unwrap();
                asked.push(from);
            }
            asked
        });
        // Без прокси: сервер на этом компьютере
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let url = format!("http://127.0.0.1:{port}/x");
        let mut log = |_: &str| {};
        let got = download_lines(&agent, &url, &url, 35, Progress::new("x", &mut log)).unwrap();
        assert_eq!(server.join().unwrap(), [None, Some(398), Some(568)]);
        let got = String::from_utf8(got).unwrap();
        // Все строки целые, ни одна из общих не потерялась
        assert!(
            got.lines().all(|l| l.len() == 9 && l.starts_with("line ")),
            "{got}"
        );
        for n in 2..100 {
            assert!(got.contains(&line(n)), "{n}");
        }
    }

    #[test]
    fn urlhaus_csv() {
        let csv = r#"################
# abuse.ch URLhaus Database Dump (CSV - recent URLs)
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3","2026-12-20 10:00:00","http://45.155.205.10:8080/bin.sh","online","2026-12-20","malware_download","elf,Mozi","https://urlhaus.abuse.ch/url/3/","x"
"2","2026-12-20 10:00:00","https://Shop.evil-example.net/a.exe","offline","","malware_download","None","https://urlhaus.abuse.ch/url/2/","x"
"1","2026-12-20 10:00:00","https://shop.evil-example.net/b.exe","online","","malware_download","Lumma","https://urlhaus.abuse.ch/url/1/","x"
"0","2026-12-20 10:00:00","https://github.com/x/y/raw/a.exe","online","","malware_download","","https://urlhaus.abuse.ch/url/0/","x"
"9","2026-12-20 10:00:00","http://192.168.0.1/a","online","","malware_download","","","x"
"#;
        let h = parse_urlhaus_csv(csv).unwrap();
        assert_eq!(h.len(), 3, "{h:?}");
        assert_eq!(h["45.155.205.10"].urls, [":8080/bin.sh"]);
        assert_eq!(h["45.155.205.10"].tags, "elf, Mozi");
        let shop = &h["shop.evil-example.net"];
        assert_eq!(shop.urls, ["/a.exe", "/b.exe"]);
        assert!(shop.online && !shop.shared);
        assert_eq!(shop.tags, "Lumma");
        assert!(h["github.com"].shared);
        assert_eq!(url_count(&h), 4);
        assert!(parse_urlhaus_csv("# nothing").is_err());

        // Фид не скачался — остаются прежние адреса
        let old = IocSet {
            url_hosts: h,
            ..Default::default()
        };
        let set = merge(&old, vec![(URLHAUS, Err("503".into()))]);
        assert_eq!(set.url_hosts, old.url_hosts);
        assert_eq!(set.sources[0].count, 4);
    }

    #[test]
    fn platforms_and_keys() {
        assert!(file_platform("ia800.us.archive.org"));
        assert!(!shared_platform("ia800.us.archive.org"));
        assert!(shared_platform("raw.githubusercontent.com"));
        assert!(shared_platform("GitHub.com."));
        assert!(!shared_platform("notgithub.com"));
        assert!(!shared_platform("evil.duckdns.org"));
        assert!(valid_key("abcDEF123"));
        assert!(!valid_key("abc/../x"));
        assert!(!valid_key(""));
    }

    #[test]
    fn bad_key_keeps_every_list_downloaded_with_a_key() {
        let mut old = IocSet::default();
        old.url_hosts.insert(
            "bad.example".into(),
            UrlHost {
                urls: vec!["/x".into()],
                ..Default::default()
            },
        );
        old.certs.insert("ab".repeat(32), IocInfo::default());
        let set = merge(&old, bad_key_feeds());
        assert_eq!(set.url_hosts.len(), 1);
        assert_eq!(set.certs.len(), 1);
        assert!(set.sources.iter().all(|s| s.error == BAD_KEY));
        assert_eq!(abuse_problems(&set.sources), [AbuseProblem::Key]);
    }

    #[test]
    fn status_survives_failure_and_old_versions() {
        let dir = std::env::temp_dir().join(format!("smoky-iocst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status(&dir).updated.is_none() && status(&dir).attempted.is_none());
        // Ни один список не скачан: видна ошибка, но не дата
        let failed = IocStatus {
            updated: None,
            attempted: Some(Local::now()),
            sources: vec![IocSource {
                name: FEODO.into(),
                count: 0,
                error: "http status: 503".into(),
            }],
        };
        save_status(&dir, &failed);
        assert_eq!(status(&dir).sources.len(), 1);
        assert!(status(&dir).updated.is_none());
        // Набор прежней версии, файла состояния ещё нет
        std::fs::remove_file(dir.join(STATUS_FILE)).unwrap();
        let set = IocSet {
            updated: Some(Local::now()),
            sources: vec![IocSource::default()],
            ..Default::default()
        };
        let json = serde_json::to_vec(&set).unwrap();
        std::fs::write(dir.join(IOC_FILE), json).unwrap();
        assert_eq!(status(&dir).updated, set.updated);
        assert_eq!(status(&dir).sources.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn abuse_errors_get_a_hint() {
        let src = |name: &str, error: &str| IocSource {
            name: name.into(),
            count: 0,
            error: error.into(),
        };
        let hints = |s: &[IocSource]| abuse_hints(s).join("\n");
        let forbidden = "https://x/<key>/full.csv.zip: http status: 403";
        let h = hints(&[src(THREATFOX, forbidden), src(URLHAUS, forbidden)]);
        assert_eq!(h.lines().count(), 1);
        assert!(h.contains("не принял ключ"));
        let h = hints(&[src(MALWAREBAZAAR, "https://x: http status: 429")]);
        assert!(h.contains("подождать"));
        // Без ключа abuse.ch подсказка про ключ не к месту
        assert!(hints(&[src(LOLDRIVERS, forbidden), src(URLHAUS, "")]).is_empty());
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
