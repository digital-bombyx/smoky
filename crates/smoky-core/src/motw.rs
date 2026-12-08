//! Пометка «скачано из интернета» (Mark of the Web): поток NTFS
//! `Zone.Identifier` рядом с файлом. Браузеры, почтовые клиенты и
//! мессенджеры пишут туда зону и, часто, адрес, откуда файл получен.

use serde::{Deserialize, Serialize};

/// Зона Интернета (URLZONE_INTERNET).
pub const ZONE_INTERNET: u32 = 3;
/// Зона ограниченных сайтов (URLZONE_UNTRUSTED).
pub const ZONE_UNTRUSTED: u32 = 4;

/// Содержимое `Zone.Identifier`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneInfo {
    /// 0 — компьютер, 1 — интрасеть, 2 — доверенные, 3 — Интернет,
    /// 4 — ограниченные.
    pub zone_id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub referrer_url: String,
}

impl ZoneInfo {
    /// Файл получен из Интернета или с ограниченного сайта.
    pub fn is_internet(&self) -> bool {
        self.zone_id >= ZONE_INTERNET
    }
}

/// Разбирает текст `Zone.Identifier` (INI, `[ZoneTransfer]`). Без
/// `ZoneId` — `None`. Адреса обрезаются до 1024 символов, из них
/// убираются логин и пароль (`user:pass@`).
pub fn parse(text: &str) -> Option<ZoneInfo> {
    let text = text.trim_start_matches('\u{feff}');
    let mut zone = None;
    let mut info = ZoneInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "zoneid" => zone = v.parse().ok(),
            "hosturl" => info.host_url = clean_url(v),
            "referrerurl" => info.referrer_url = clean_url(v),
            _ => {}
        }
    }
    info.zone_id = zone?;
    Some(info)
}

fn clean_url(url: &str) -> String {
    let url = crate::redact::command_line(url);
    url.chars().take(1024).collect()
}

/// Декодирует байты потока: UTF-16 с BOM или UTF-8 / ANSI.
pub fn parse_bytes(data: &[u8]) -> Option<ZoneInfo> {
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return parse(&String::from_utf16_lossy(&units));
    }
    parse(&String::from_utf8_lossy(data))
}

/// Читает `Zone.Identifier` файла. На не-NTFS и вне Windows — `None`.
pub fn read(path: &str) -> Option<ZoneInfo> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
    if name.is_empty() || name.contains(':') {
        // Уже альтернативный поток — не трогаем
        return None;
    }
    let data = std::fs::read(format!("{path}:Zone.Identifier")).ok()?;
    if data.len() > 64 * 1024 {
        return None;
    }
    parse_bytes(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_download() {
        let z = parse(
            "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/page\r\nHostUrl=https://user:secret@cdn.example.com/a.exe\r\n",
        )
        .unwrap();
        assert_eq!(z.zone_id, 3);
        assert!(z.is_internet());
        assert_eq!(z.referrer_url, "https://example.com/page");
        assert!(!z.host_url.contains("secret"));
        assert!(z.host_url.contains("cdn.example.com/a.exe"));
    }

    #[test]
    fn local_zone_and_garbage() {
        let z = parse("[ZoneTransfer]\nZoneId=1\n").unwrap();
        assert!(!z.is_internet());
        assert!(parse("[ZoneTransfer]\nHostUrl=x\n").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn utf16_stream() {
        let mut d = vec![0xFF, 0xFE];
        d.extend(
            "[ZoneTransfer]\r\nZoneId=4\r\n"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes()),
        );
        assert_eq!(parse_bytes(&d).unwrap().zone_id, ZONE_UNTRUSTED);
    }

    #[test]
    fn missing_file() {
        assert!(read("/definitely/not/here").is_none());
        assert!(read("").is_none());
    }
}
