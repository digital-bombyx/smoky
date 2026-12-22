//! Индикаторы компрометации из открытых фидов (abuse.ch): адреса и домены
//! серверов управления ботнетами. Скачиваются по команде обновления,
//! сверяются с соединениями и DNS-кэшем при триаже — без запросов в сеть
//! во время проверки.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Что известно об индикаторе.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IocInfo {
    /// Фид: `ThreatFox`, `Feodo Tracker`.
    pub source: String,
    /// Семейство вредоноса (`Cobalt Strike`, `AsyncRAT` …).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub malware: String,
    /// Тип угрозы фида (`botnet_cc`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub threat: String,
    /// Уверенность фида, 0–100.
    #[serde(default)]
    pub confidence: u8,
    /// Порт сервера управления, если фид его указал.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Сводка по одному фиду.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IocSource {
    pub name: String,
    pub count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Набор индикаторов.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IocSet {
    pub updated: Option<DateTime<Local>>,
    pub sources: Vec<IocSource>,
    /// IP-адрес → сведения.
    pub ips: HashMap<String, IocInfo>,
    /// Домен в нижнем регистре, без точки в конце → сведения.
    pub domains: HashMap<String, IocInfo>,
    /// SHA-256 драйвера в нижнем регистре → сведения (LOLDrivers).
    #[serde(default)]
    pub drivers: HashMap<String, IocInfo>,
    /// SHA-256 сертификата подписи в нижнем регистре → сведения
    /// (блок-лист abuse.ch CSCB); `malware` — чем подписывали.
    #[serde(default)]
    pub certs: HashMap<String, IocInfo>,
    /// Сайт, с которого раздавали вредоносы, → его адреса (URLhaus).
    #[serde(default)]
    pub url_hosts: HashMap<String, UrlHost>,
}

/// Сайт из URLhaus.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UrlHost {
    /// Метки фида через запятую (`Mozi, elf`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tags: String,
    /// Хотя бы один адрес раздавал вредонос на момент выгрузки.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub online: bool,
    /// Общая площадка (GitHub, облачное хранилище): сам сайт ничего не
    /// значит, сравнивать можно только полный адрес.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// Что в адресах после имени сайта: `:8080/a.exe`, `/b?x=1`.
    /// По возрастанию: у GitHub их больше ста тысяч, поиск двоичный.
    pub urls: Vec<String>,
}

/// Совпадение адреса с URLhaus.
#[derive(Debug, Clone, PartialEq)]
pub struct UrlHit<'a> {
    pub host: String,
    /// Совпал полный адрес, а не только сайт.
    pub exact: bool,
    pub info: &'a UrlHost,
}

/// Разобрать адрес на имя сайта (в нижнем регистре) и остаток: порт (кроме
/// обычного), путь и параметры. Протокол, логин с паролем и `#…`
/// отбрасываются; протокол можно не писать.
pub fn split_url(url: &str) -> Option<(String, String)> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => (String::new(), url),
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let cut = rest.find(['/', '?', '\\']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(cut);
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, p),
        _ => (authority, ""),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // `about:internet`, `localhost` — не сайты
    if !host.contains('.') && !host.starts_with('[') {
        return None;
    }
    let default_port = match scheme.as_str() {
        "https" => port == "443",
        "http" => port == "80",
        _ => port == "80" || port == "443",
    };
    let port = if port.is_empty() || default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let tail = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    Some((host, format!("{port}{tail}")))
}

impl IocSet {
    pub fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.domains.is_empty() && self.drivers.is_empty()
    }

    /// Сертификат подписи (SHA-256, любой регистр) в блок-листе.
    pub fn cert(&self, sha256: &str) -> Option<&IocInfo> {
        self.certs.get(&sha256.trim().to_ascii_lowercase())
    }

    /// Адрес раздавал вредоносы: совпал целиком или хотя бы сайт. Сайт
    /// общей площадки сам по себе не совпадение.
    pub fn url(&self, url: &str) -> Option<UrlHit<'_>> {
        let (host, tail) = split_url(url)?;
        let info = self.url_hosts.get(&host)?;
        let exact = info.urls.binary_search(&tail).is_ok();
        (exact || !info.shared).then_some(UrlHit { host, exact, info })
    }

    /// Индикатор для IP (IPv4 или IPv6, как в таблице соединений).
    pub fn ip(&self, addr: &str) -> Option<&IocInfo> {
        let a = addr.trim().trim_start_matches("::ffff:");
        self.ips.get(a)
    }

    /// Индикатор для имени: само имя или любой из родительских доменов
    /// (`a.b.evil.test` совпадает с `evil.test`). Домены верхнего уровня
    /// сами по себе не считаются.
    pub fn domain(&self, name: &str) -> Option<(&str, &IocInfo)> {
        let mut n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        loop {
            if !n.contains('.') {
                return None;
            }
            if let Some((k, v)) = self.domains.get_key_value(&n) {
                return Some((k.as_str(), v));
            }
            match n.split_once('.') {
                Some((_, rest)) => n = rest.to_string(),
                None => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        let mut s = IocSet::default();
        s.ips.insert("203.0.113.7".into(), IocInfo::default());
        s.domains.insert("evil.test".into(), IocInfo::default());
        assert!(s.ip("203.0.113.7").is_some());
        assert!(s.ip("::ffff:203.0.113.7").is_some());
        assert!(s.ip("203.0.113.8").is_none());
        assert_eq!(s.domain("C2.Evil.Test.").unwrap().0, "evil.test");
        assert!(s.domain("evil.test").is_some());
        assert!(s.domain("notevil.test").is_none());
        assert!(s.domain("test").is_none());
    }

    #[test]
    fn url_parts() {
        let s = |u: &str| split_url(u).map(|(h, t)| format!("{h}|{t}"));
        assert_eq!(
            s("HTTPS://User:pw@Evil.Test:443/A.exe?x=1#top").unwrap(),
            "evil.test|/A.exe?x=1"
        );
        assert_eq!(
            s("http://203.0.113.7:8080/i").unwrap(),
            "203.0.113.7|:8080/i"
        );
        assert_eq!(s("http://evil.test:443").unwrap(), "evil.test|:443/");
        assert_eq!(s("evil.test/a").unwrap(), "evil.test|/a");
        assert!(s("about:internet").is_none());
        assert!(s("localhost/x").is_none());
        assert!(s("").is_none());
    }

    #[test]
    fn url_lookup() {
        let mut s = IocSet::default();
        s.url_hosts.insert(
            "evil.test".into(),
            UrlHost {
                urls: vec!["/a.exe".into()],
                ..Default::default()
            },
        );
        s.url_hosts.insert(
            "github.com".into(),
            UrlHost {
                shared: true,
                urls: vec!["/bad/repo/a.exe".into()],
                ..Default::default()
            },
        );
        assert!(s.url("https://evil.test/a.exe").unwrap().exact);
        assert!(!s.url("https://evil.test/other").unwrap().exact);
        // Соседний поддомен не при чём, путь чувствителен к регистру
        assert!(s.url("https://www.evil.test/a.exe").is_none());
        assert!(!s.url("https://evil.test/A.EXE").unwrap().exact);
        assert!(s.url("https://github.com/bad/repo/a.exe").unwrap().exact);
        assert!(s.url("https://github.com/good/repo").is_none());
    }
}
