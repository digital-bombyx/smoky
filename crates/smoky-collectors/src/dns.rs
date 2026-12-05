//! DNS-кэш (аналог `Get-DnsClientCache`).
//!
//! Имена берём из недокументированной, но стабильной с Windows XP функции
//! `DnsGetCacheDataTable` (dnsapi.dll), данные — через `DnsQuery_W` с
//! `DNS_QUERY_NO_WIRE_QUERY`: только из кэша, без сетевых запросов.
//! Анализ (DGA, редкие TLD) — в smoky-analysis.

use smoky_core::snapshot::DnsEntry;

#[cfg(windows)]
pub fn collect() -> Vec<DnsEntry> {
    win::collect()
}

#[cfg(not(windows))]
pub fn collect() -> Vec<DnsEntry> {
    Vec::new()
}

#[cfg(windows)]
mod win {
    use smoky_core::snapshot::DnsEntry;
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeFlat, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA,
        DNS_RECORDW, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA,
    };

    #[repr(C)]
    struct DnsCacheEntry {
        next: *mut DnsCacheEntry,
        name: PWSTR,
        rtype: u16,
        data_length: u16,
        flags: u32,
    }

    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsGetCacheDataTable(entry: *mut *mut DnsCacheEntry) -> i32;
    }

    /// Имена из кэша с типами A/AAAA.
    fn cache_names() -> BTreeSet<(String, u16)> {
        let mut names = BTreeSet::new();
        let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
        // SAFETY: функция заполняет связный список, который мы обходим до null
        // и освобождаем DnsFree(DnsFreeFlat) поэлементно, как делает ipconfig.
        unsafe {
            if DnsGetCacheDataTable(&mut head) == 0 {
                return names;
            }
            let mut cur = head;
            while !cur.is_null() {
                let e = &*cur;
                if !e.name.is_null() && (e.rtype == DNS_TYPE_A.0 || e.rtype == DNS_TYPE_AAAA.0) {
                    if let Ok(n) = e.name.to_string() {
                        names.insert((n.to_lowercase(), e.rtype));
                    }
                }
                let next = e.next;
                if !e.name.is_null() {
                    DnsFree(Some(e.name.0 as *const _), DnsFreeFlat);
                }
                DnsFree(Some(cur as *const _), DnsFreeFlat);
                cur = next;
            }
        }
        names
    }

    pub fn collect() -> Vec<DnsEntry> {
        let mut out = Vec::new();
        for (entry, rtype) in cache_names() {
            let wide: Vec<u16> = entry.encode_utf16().chain(std::iter::once(0)).collect();
            let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
            // SAFETY: имя — нуль-терминированная строка, живущая до конца вызова;
            // результат освобождается DnsFree(DnsFreeRecordList).
            unsafe {
                let status = DnsQuery_W(
                    PCWSTR(wide.as_ptr()),
                    DNS_TYPE(rtype),
                    DNS_QUERY_NO_WIRE_QUERY,
                    None,
                    &mut results,
                    None,
                );
                if status.0 != 0 || results.is_null() {
                    continue;
                }
                let mut rec = results as *mut DNS_RECORDW;
                while !rec.is_null() {
                    let r = &*rec;
                    let data = if r.wType == DNS_TYPE_A.0 {
                        Some(Ipv4Addr::from(u32::from_be(r.Data.A.IpAddress)).to_string())
                    } else if r.wType == DNS_TYPE_AAAA.0 {
                        Some(Ipv6Addr::from(r.Data.AAAA.Ip6Address.IP6Byte).to_string())
                    } else {
                        None
                    };
                    if let Some(data) = data {
                        if r.dwTtl > 0 {
                            out.push(DnsEntry {
                                entry: entry.clone(),
                                name: r.pName.to_string().unwrap_or_default(),
                                data,
                                ttl: r.dwTtl,
                            });
                        }
                    }
                    rec = r.pNext;
                }
                DnsFree(Some(results as *const _), DnsFreeRecordList);
            }
        }
        out
    }
}
