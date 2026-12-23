//! Репутация хэшей найденного: MalwareBazaar и VirusTotal.
//!
//! По желанию и со своим ключом: в сервисы уходит только SHA-256, сами
//! файлы никуда не загружаются. Ключи бесплатные: MalwareBazaar —
//! Auth-Key на <https://auth.abuse.ch/>, VirusTotal — ключ публичного API
//! (4 запроса в минуту).

use crate::update::{refuse_redirect, tr};
use serde::{Deserialize, Serialize};

/// Ключи сервисов; пустой ключ — сервис не спрашиваем.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Keys {
    #[serde(default)]
    pub malwarebazaar: String,
    #[serde(default)]
    pub virustotal: String,
}

impl Keys {
    pub fn any(&self) -> bool {
        !self.malwarebazaar.trim().is_empty() || !self.virustotal.trim().is_empty()
    }
}

/// Ответ одного сервиса.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verdict {
    /// Хэш известен как вредоносный.
    Known {
        /// Семейство или метка угрозы.
        label: String,
        /// Для VirusTotal: «54/72 антивирусов».
        #[serde(skip_serializing_if = "Option::is_none")]
        detections: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        first_seen: Option<String>,
        link: String,
    },
    /// Сервис хэш знает, но вредоносным не считает (VirusTotal: 0 срабатываний).
    Clean {
        link: String,
    },
    NotFound,
    Error {
        message: String,
        /// Код для перевода в интерфейсе: `bad_key`, `rate_limit`.
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<&'static str>,
    },
}

/// Репутация одного хэша.
#[derive(Debug, Clone, Serialize)]
pub struct Reputation {
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub malwarebazaar: Option<Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virustotal: Option<Verdict>,
}

fn is_sha256(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

fn http_error(service: &str, e: ureq::Error) -> Verdict {
    let (message, code) = match e {
        ureq::Error::StatusCode(401 | 403) => {
            let text = tr("the key was rejected", "ключ не подошёл");
            (format!("{service}: {text}"), Some("bad_key"))
        }
        ureq::Error::StatusCode(429) => {
            let text = tr("request limit reached", "превышен лимит запросов");
            (format!("{service}: {text}"), Some("rate_limit"))
        }
        e => (format!("{service}: {e}"), None),
    };
    Verdict::Error { message, code }
}

/// Разобрать ответ MalwareBazaar `get_info`.
pub fn parse_malwarebazaar(sha256: &str, body: &str) -> Verdict {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return Verdict::Error {
                message: format!("MalwareBazaar: {e}"),
                code: None,
            }
        }
    };
    match v["query_status"].as_str() {
        Some("ok") => {
            let d = &v["data"][0];
            let label = d["signature"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    d["tags"].as_array().map(|t| {
                        t.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "malware".into());
            Verdict::Known {
                label,
                detections: None,
                first_seen: d["first_seen"].as_str().map(String::from),
                link: format!("https://bazaar.abuse.ch/sample/{sha256}/"),
            }
        }
        Some("hash_not_found") | Some("no_results") => Verdict::NotFound,
        Some(other) => Verdict::Error {
            message: format!("MalwareBazaar: {other}"),
            code: None,
        },
        None => Verdict::Error {
            message: format!(
                "MalwareBazaar: {}",
                tr("unexpected answer", "непонятный ответ")
            ),
            code: None,
        },
    }
}

/// Разобрать ответ VirusTotal `GET /api/v3/files/{hash}`.
pub fn parse_virustotal(sha256: &str, body: &str) -> Verdict {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return Verdict::Error {
                message: format!("VirusTotal: {e}"),
                code: None,
            }
        }
    };
    let a = &v["data"]["attributes"];
    let stats = &a["last_analysis_stats"];
    let n = |k: &str| stats[k].as_u64().unwrap_or(0);
    let bad = n("malicious");
    let suspicious = n("suspicious");
    let total = bad + suspicious + n("undetected") + n("harmless");
    let link = format!("https://www.virustotal.com/gui/file/{sha256}");
    // Нет статистики (анализ не готов) — это не «чисто»: пользователь может
    // поверить и восстановить файл из карантина
    if total == 0 {
        return Verdict::NotFound;
    }
    if bad == 0 && suspicious == 0 {
        return Verdict::Clean { link };
    }
    let label = a["popular_threat_classification"]["suggested_threat_label"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| if bad > 0 { "malicious" } else { "suspicious" }.into());
    let first_seen = a["first_submission_date"]
        .as_i64()
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|d| d.format("%Y-%m-%d").to_string());
    Verdict::Known {
        label,
        detections: Some(if bad == 0 {
            format!("{bad}/{total} (+{suspicious} suspicious)")
        } else {
            format!("{bad}/{total}")
        }),
        first_seen,
        link,
    }
}

fn malwarebazaar(agent: &ureq::Agent, key: &str, sha256: &str) -> Verdict {
    let resp = agent
        .post("https://mb-api.abuse.ch/api/v1/")
        .header("Auth-Key", key.trim())
        .send_form([("query", "get_info"), ("hash", sha256)]);
    match refuse_redirect(resp).and_then(|mut r| r.body_mut().read_to_string()) {
        Ok(body) => parse_malwarebazaar(sha256, &body),
        Err(e) => http_error("MalwareBazaar", e),
    }
}

fn virustotal(agent: &ureq::Agent, key: &str, sha256: &str) -> Verdict {
    let resp = agent
        .get(&format!("https://www.virustotal.com/api/v3/files/{sha256}"))
        .header("x-apikey", key.trim())
        .call();
    match refuse_redirect(resp).and_then(|mut r| r.body_mut().read_to_string()) {
        Ok(body) => parse_virustotal(sha256, &body),
        Err(ureq::Error::StatusCode(404)) => Verdict::NotFound,
        Err(e) => http_error("VirusTotal", e),
    }
}

/// Ограничитель частоты: не больше `per_minute` запросов за любые 60 с.
/// Публичный ключ VirusTotal — 4 запроса в минуту; без паузы все хэши
/// после четвёртого получали бы 429.
pub struct Pacer {
    per_minute: usize,
    window: std::time::Duration,
    recent: std::collections::VecDeque<std::time::Instant>,
}

impl Pacer {
    pub fn new(per_minute: usize) -> Self {
        Self {
            per_minute: per_minute.max(1),
            window: std::time::Duration::from_secs(60),
            recent: Default::default(),
        }
    }

    /// Сколько ждать перед следующим запросом (и записать его).
    pub fn next_delay(&mut self, now: std::time::Instant) -> std::time::Duration {
        while self
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.window)
        {
            self.recent.pop_front();
        }
        let wait = if self.recent.len() >= self.per_minute {
            let oldest = self.recent[self.recent.len() - self.per_minute];
            self.window.saturating_sub(now.duration_since(oldest))
        } else {
            std::time::Duration::ZERO
        };
        self.recent.push_back(now + wait);
        wait
    }
}

/// Спросить сервисы, для которых есть ключ. Повторы хэшей схлопываются.
pub fn lookup(keys: &Keys, hashes: &[String]) -> Vec<Reputation> {
    let agent = crate::update::keyed_agent();
    let mut seen = std::collections::HashSet::new();
    let mut vt_pacer = Pacer::new(4);
    hashes
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| is_sha256(h) && seen.insert(h.clone()))
        .map(|h| Reputation {
            malwarebazaar: (!keys.malwarebazaar.trim().is_empty())
                .then(|| malwarebazaar(&agent, &keys.malwarebazaar, &h)),
            virustotal: (!keys.virustotal.trim().is_empty()).then(|| {
                std::thread::sleep(vt_pacer.next_delay(std::time::Instant::now()));
                virustotal(&agent, &keys.virustotal, &h)
            }),
            sha256: h,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d";

    #[test]
    fn virustotal_suspicious_or_empty_is_not_clean() {
        let susp = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":3,"undetected":60}}}}"#;
        assert!(matches!(parse_virustotal(H, susp), Verdict::Known { .. }));
        let empty = r#"{"data":{"attributes":{}}}"#;
        assert!(matches!(parse_virustotal(H, empty), Verdict::NotFound));
    }

    #[test]
    fn pacer_spaces_requests() {
        let t0 = std::time::Instant::now();
        let mut p = Pacer::new(4);
        for _ in 0..4 {
            assert_eq!(p.next_delay(t0), std::time::Duration::ZERO);
        }
        let d = p.next_delay(t0 + std::time::Duration::from_secs(10));
        assert_eq!(d, std::time::Duration::from_secs(50));
    }

    #[test]
    fn malwarebazaar_known_and_missing() {
        let ok = r#"{"query_status":"ok","data":[{"sha256_hash":"x","signature":"AgentTesla","first_seen":"2025-03-01 10:00:00","tags":["exe"]}]}"#;
        match parse_malwarebazaar(H, ok) {
            Verdict::Known {
                label,
                first_seen,
                link,
                ..
            } => {
                assert_eq!(label, "AgentTesla");
                assert_eq!(first_seen.as_deref(), Some("2025-03-01 10:00:00"));
                assert!(link.ends_with(&format!("{H}/")));
            }
            v => panic!("{v:?}"),
        }
        let tags = r#"{"query_status":"ok","data":[{"signature":null,"tags":["loader","exe"]}]}"#;
        assert!(
            matches!(parse_malwarebazaar(H, tags), Verdict::Known { label, .. } if label == "loader, exe")
        );
        assert_eq!(
            parse_malwarebazaar(H, r#"{"query_status":"hash_not_found"}"#),
            Verdict::NotFound
        );
    }

    #[test]
    fn virustotal_stats() {
        let bad = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":54,"suspicious":2,"undetected":14,"harmless":0},
            "popular_threat_classification":{"suggested_threat_label":"trojan.agenttesla/msil"},"first_submission_date":1700000000}}}"#;
        match parse_virustotal(H, bad) {
            Verdict::Known {
                label,
                detections,
                first_seen,
                ..
            } => {
                assert_eq!(label, "trojan.agenttesla/msil");
                assert_eq!(detections.as_deref(), Some("54/70"));
                assert_eq!(first_seen.as_deref(), Some("2023-11-14"));
            }
            v => panic!("{v:?}"),
        }
        let clean =
            r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"undetected":70}}}}"#;
        assert!(matches!(parse_virustotal(H, clean), Verdict::Clean { .. }));
    }

    #[test]
    fn no_keys_no_requests_and_bad_hashes_dropped() {
        let r = lookup(
            &Keys::default(),
            &[H.to_uppercase(), H.into(), "nope".into()],
        );
        assert_eq!(r.len(), 1);
        assert!(r[0].malwarebazaar.is_none() && r[0].virustotal.is_none());
    }
}
