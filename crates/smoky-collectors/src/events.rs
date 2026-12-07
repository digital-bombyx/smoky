//! События журналов Windows за последние 24 часа (аналог
//! `Get-IRSecurityEvents`). XPath-фильтр выполняет сама служба журналов,
//! поэтому в память попадают только нужные события.
//!
//! Отличие от IRScout: событие 7045 (установка службы) пишется в журнал
//! System, а не Security, — его запрашиваем там.

use regex::Regex;
use smoky_core::snapshot::SecurityEvent;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Сколько событий брать на один ID (самые свежие). Лимит отдельный для
/// каждого ID: иначе шумные 4624/4688 вытесняли бы редкие 1102 (очистка
/// журнала) и 4720 (новая учётная запись).
pub const MAX_EVENTS_PER_ID: usize = 2000;

const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// XPath-запрос по списку ID за последние 24 часа.
pub fn xpath(ids: &[u32]) -> String {
    let ids: Vec<String> = ids.iter().map(|i| format!("EventID={i}")).collect();
    format!(
        "*[System[({}) and TimeCreated[timediff(@SystemTime) <= {WINDOW_MS}]]]",
        ids.join(" or ")
    )
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

static RE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<EventID[^>]*>(\d+)</EventID>").unwrap());
static RE_TIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<TimeCreated SystemTime=['"]([^'"]+)['"]"#).unwrap());
static RE_DATA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<Data Name=['"]([^'"]+)['"](?:/>|>([^<]*)</Data>)"#).unwrap());

/// Разобрать XML события (`EvtRenderEventXml`).
pub fn parse_event_xml(xml: &str) -> Option<SecurityEvent> {
    let id = RE_ID.captures(xml)?[1].parse().ok()?;
    let time = RE_TIME
        .captures(xml)
        .and_then(|c| chrono::DateTime::parse_from_rfc3339(&c[1]).ok())
        .map(|t| t.with_timezone(&chrono::Local));
    let data: BTreeMap<String, String> = RE_DATA
        .captures_iter(xml)
        .map(|c| {
            let v = c.get(2).map(|m| unescape(m.as_str())).unwrap_or_default();
            (c[1].to_string(), v)
        })
        .filter(|(_, v)| !v.is_empty() && v != "-")
        .collect();
    Some(SecurityEvent { id, time, data })
}

#[cfg(windows)]
fn query(channel: &str, ids: &[u32], limit: usize) -> Option<Vec<SecurityEvent>> {
    use windows::core::HSTRING;
    use windows::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
        EvtRenderEventXml, EVT_HANDLE,
    };

    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    unsafe {
        let q = EvtQuery(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(xpath(ids)),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
        .ok()?;

        let mut buf: Vec<u16> = vec![0; 16 * 1024];
        'outer: while out.len() < limit {
            let mut handles = [0isize; 64];
            let mut got = 0u32;
            if EvtNext(q, &mut handles, 1000, 0, &mut got).is_err() || got == 0 {
                break;
            }
            let batch = &handles[..got as usize];
            for (i, &h) in batch.iter().enumerate() {
                let h = EVT_HANDLE(h);
                let mut used = 0u32;
                let mut props = 0u32;
                let mut ok = EvtRender(
                    None,
                    h,
                    EvtRenderEventXml.0,
                    (buf.len() * 2) as u32,
                    Some(buf.as_mut_ptr().cast()),
                    &mut used,
                    &mut props,
                )
                .is_ok();
                if !ok && used as usize > buf.len() * 2 {
                    buf.resize(used as usize / 2 + 1, 0);
                    ok = EvtRender(
                        None,
                        h,
                        EvtRenderEventXml.0,
                        (buf.len() * 2) as u32,
                        Some(buf.as_mut_ptr().cast()),
                        &mut used,
                        &mut props,
                    )
                    .is_ok();
                }
                if ok {
                    let len = (used as usize / 2).saturating_sub(1).min(buf.len());
                    let xml = String::from_utf16_lossy(&buf[..len]);
                    if let Some(e) = parse_event_xml(&xml) {
                        out.push(e);
                    }
                }
                let _ = EvtClose(h);
                if out.len() >= limit {
                    // закрыть оставшиеся хэндлы пачки
                    for &rest in &batch[i + 1..] {
                        let _ = EvtClose(EVT_HANDLE(rest));
                    }
                    break 'outer;
                }
            }
        }
        let _ = EvtClose(q);
    }
    Some(out)
}

/// События из `ids` за 24 часа. `None` — журнал Security не прочитать
/// (нужны права администратора).
#[cfg(windows)]
pub fn collect(ids: &[u32]) -> Option<Vec<SecurityEvent>> {
    let (system, security): (Vec<u32>, Vec<u32>) = ids.iter().partition(|&&i| i == 7045);
    let mut events = Vec::new();
    for (i, id) in security.iter().enumerate() {
        match query("Security", &[*id], MAX_EVENTS_PER_ID) {
            Some(e) => events.extend(e),
            // Первый запрос не прошёл — журнал недоступен (нет прав)
            None if i == 0 => return None,
            None => {}
        }
    }
    for id in &system {
        events.extend(query("System", &[*id], MAX_EVENTS_PER_ID).unwrap_or_default());
    }
    Some(events)
}

#[cfg(not(windows))]
pub fn collect(_ids: &[u32]) -> Option<Vec<SecurityEvent>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpath_query() {
        assert_eq!(
            xpath(&[4625, 4720]),
            "*[System[(EventID=4625 or EventID=4720) and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
        );
    }

    #[test]
    fn parses_event_xml() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-05T17:58:01.1234567Z'/></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>203.0.113.7</Data><Data Name='WorkstationName'>-</Data><Data Name='Empty'/><Data Name='Note'>a &amp; b</Data></EventData></Event>"#;
        let e = parse_event_xml(xml).unwrap();
        assert_eq!(e.id, 4625);
        assert!(e.time.is_some());
        assert_eq!(e.data["TargetUserName"], "admin");
        assert_eq!(e.data["IpAddress"], "203.0.113.7");
        assert_eq!(e.data["Note"], "a & b");
        assert!(!e.data.contains_key("WorkstationName"));
        assert!(!e.data.contains_key("Empty"));
    }
}
