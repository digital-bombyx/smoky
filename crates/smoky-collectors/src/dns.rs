//! DNS-кэш (аналог `Get-DnsClientCache`).
//!
//! Читаем WMI-класс `MSFT_DNSClientCache` из `ROOT\StandardCimv2` — тот же
//! источник, что у `Get-DnsClientCache` в IRScout. Берём только успешные
//! ответы (Status = 0) с TTL > 0. Анализ (DGA, редкие TLD) — в smoky-analysis.

use smoky_core::snapshot::DnsEntry;

/// `None` — кэш прочитать не удалось (служба DNS-клиента выключена, сбой WMI).
#[cfg(windows)]
pub fn collect() -> Option<Vec<DnsEntry>> {
    use serde::Deserialize;
    use wmi::WMIConnection;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        entry: Option<String>,
        name: Option<String>,
        data: Option<String>,
        time_to_live: Option<u32>,
        status: Option<u32>,
    }

    let con = WMIConnection::with_namespace_path(r"ROOT\StandardCimv2").ok()?;
    let rows: Vec<Row> = con
        .raw_query("SELECT Entry, Name, Data, TimeToLive, Status FROM MSFT_DNSClientCache")
        .ok()?;
    let out = rows
        .into_iter()
        .filter(|r| r.status == Some(0) && r.time_to_live.unwrap_or(0) > 0)
        .filter_map(|r| {
            Some(DnsEntry {
                entry: r.entry?.to_lowercase(),
                name: r.name.unwrap_or_default(),
                data: r.data.unwrap_or_default(),
                ttl: r.time_to_live.unwrap_or(0),
            })
        })
        .collect();
    Some(out)
}

#[cfg(not(windows))]
pub fn collect() -> Option<Vec<DnsEntry>> {
    None
}
