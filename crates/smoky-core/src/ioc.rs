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
}

impl IocSet {
    pub fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.domains.is_empty() && self.drivers.is_empty()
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
}
