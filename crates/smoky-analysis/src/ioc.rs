//! Сверка соединений и DNS-кэша с офлайн-индикаторами abuse.ch
//! (ThreatFox, Feodo Tracker). Набор скачивается командой обновления;
//! здесь — только поиск по нему, без сети.

use serde::Serialize;
use smoky_core::ioc::{IocInfo, IocSet};
use smoky_core::snapshot::{SystemSnapshot, TcpState};
use smoky_core::{Finding, Severity};
use std::collections::BTreeMap;

pub const CAT: &str = "Threat Intel";

/// Набор старше этого срока — предупреждение INFO: адреса серверов
/// управления живут дни и недели.
pub const STALE_DAYS: i64 = 14;

#[derive(Serialize)]
struct ConnHit<'a> {
    pid: u32,
    process: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<&'a str>,
    remote: String,
    source: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    malware: &'a str,
    confidence: u8,
}

#[derive(Serialize)]
struct DomainConnHit<'a> {
    pid: u32,
    process: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<&'a str>,
    remote: String,
    domain: &'a str,
    indicator: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    malware: &'a str,
    confidence: u8,
}

/// Браузеры: через общие адреса CDN к ним приходят тысячи сайтов, так что
/// совпадение адреса с доменом из списка у них — довод слабее.
const BROWSERS: &[&str] = &[
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "browser.exe",
    "librewolf.exe",
    "waterfox.exe",
    "chromium.exe",
    "msedgewebview2.exe",
];

/// Адрес без префикса IPv4-mapped IPv6, в нижнем регистре.
fn plain_ip(addr: &str) -> String {
    let a = addr.trim().to_ascii_lowercase();
    a.strip_prefix("::ffff:").map(str::to_string).unwrap_or(a)
}

/// По адресу можно судить, с каким сервером связана программа. Отключённый
/// домен или DNS-фильтр отвечает заглушкой — `127.0.0.1`, `0.0.0.0` или
/// адресом в локальной сети, — а к ним подключено множество обычных
/// программ.
fn is_attributable(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            // 0.0.0.0/8 и адреса провайдерского NAT 100.64.0.0/10
            !(a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || x == 0
                || (x == 100 && (64..128).contains(&y)))
        }
        std::net::IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_unique_local()
                || a.is_unicast_link_local())
        }
    }
}

#[derive(Serialize)]
struct DnsHit<'a> {
    name: &'a str,
    indicator: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    resolved: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    malware: &'a str,
    confidence: u8,
}

fn families<'a>(infos: impl Iterator<Item = &'a IocInfo>) -> String {
    let mut names: Vec<&str> = infos
        .map(|i| i.malware.as_str())
        .filter(|m| !m.is_empty())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        "unknown family".into()
    } else {
        names.join(", ")
    }
}

/// Находки по индикаторам.
///
/// * соединение с адресом сервера управления на его порт (или фид порт
///   не указал) — ALERT; на другой порт — WARN: тот же адрес может
///   обслуживать и обычный сайт;
/// * процесс соединён с адресом, в который DNS-кэш разрешил домен из
///   списка, — ALERT с именем процесса (у браузера — WARN: общий адрес
///   CDN мог прийти от другого сайта); локальные адреса не в счёт;
/// * имя из DNS-кэша (или его родительский домен) в списке, но ни одно
///   соединение не идёт на его адрес — WARN: кэш говорит о запросе, но
///   не о том, какой программой;
/// * набор не скачан или устарел — INFO.
pub fn check(snapshot: &SystemSnapshot, iocs: &IocSet) -> Vec<Finding> {
    let mut out = Vec::new();
    if iocs.is_empty() {
        out.push(Finding::new(
            CAT,
            Severity::Info,
            "Connections and DNS were not checked against abuse.ch threat feeds: the feeds aren't downloaded (smoky-cli update-ioc)",
        ));
        return out;
    }
    if let Some(updated) = iocs.updated {
        let age = (chrono::Local::now() - updated).num_days();
        if age > STALE_DAYS {
            out.push(Finding::new(
                CAT,
                Severity::Info,
                format!(
                    "abuse.ch threat feeds are {age} days old: update them (smoky-cli update-ioc)"
                ),
            ));
        }
    }

    let procs: BTreeMap<u32, _> = snapshot.processes.iter().map(|p| (p.pid, p)).collect();
    let mut strong = Vec::new();
    let mut weak = Vec::new();
    // Соединения, у которых адрес сам в списке: связь с доменом для них
    // уже не нужна
    let mut ip_listed = Vec::new();
    for c in &snapshot.connections {
        if c.state == TcpState::Listen {
            continue;
        }
        let Some(info) = iocs.ip(&c.remote_addr) else {
            continue;
        };
        ip_listed.push((c.pid, plain_ip(&c.remote_addr), c.remote_port));
        let p = procs.get(&c.pid);
        let hit = (
            ConnHit {
                pid: c.pid,
                process: p.map(|p| p.name.as_str()).unwrap_or(""),
                exe: p.and_then(|p| p.exe.as_deref()),
                remote: format!("{}:{}", c.remote_addr, c.remote_port),
                source: &info.source,
                malware: &info.malware,
                confidence: info.confidence,
            },
            info,
        );
        if info.port.is_none_or(|port| port == c.remote_port) {
            strong.push(hit);
        } else {
            weak.push(hit);
        }
    }
    for (hits, sev, what) in [
        (
            strong,
            Severity::Alert,
            "Connection to a known botnet C2 server",
        ),
        (
            weak,
            Severity::Warn,
            "Connection to an address listed as a botnet C2 server (different port)",
        ),
    ] {
        if hits.is_empty() {
            continue;
        }
        let fam = families(hits.iter().map(|h| h.1));
        let data: Vec<&ConnHit> = hits.iter().map(|h| &h.0).collect();
        out.push(
            Finding::new(
                CAT,
                sev,
                format!("{what}: {fam} ({} connections)", data.len()),
            )
            .with_mitre(vec!["T1071".into()])
            .with_data(&data),
        );
    }

    out.extend(drivers(snapshot, iocs));

    // Имена из DNS-кэша, попавшие в список, и адреса, в которые они
    // разрешились
    let mut seen = BTreeMap::new();
    let mut resolved: BTreeMap<String, Vec<(&str, &str, &IocInfo)>> = BTreeMap::new();
    for e in &snapshot.dns {
        for name in [&e.entry, &e.name] {
            if name.is_empty() {
                continue;
            }
            if let Some((ind, info)) = iocs.domain(name) {
                let key = name.trim_end_matches('.').to_ascii_lowercase();
                if e.data.parse().is_ok_and(is_attributable) {
                    let list = resolved.entry(plain_ip(&e.data)).or_default();
                    if !list
                        .iter()
                        .any(|(n, _, _)| n.eq_ignore_ascii_case(name.trim_end_matches('.')))
                    {
                        list.push((name.trim_end_matches('.'), ind, info));
                    }
                }
                seen.entry(key).or_insert((
                    DnsHit {
                        name,
                        indicator: ind,
                        resolved: &e.data,
                        source: &info.source,
                        malware: &info.malware,
                        confidence: info.confidence,
                    },
                    info,
                ));
            }
        }
    }

    // Соединения на эти адреса: теперь известно, какая программа
    let mut attributed = std::collections::BTreeSet::new();
    let mut by_process = Vec::new();
    let mut by_browser = Vec::new();
    for c in &snapshot.connections {
        if c.state == TcpState::Listen {
            continue;
        }
        let ip = plain_ip(&c.remote_addr);
        if ip_listed
            .iter()
            .any(|(pid, a, port)| *pid == c.pid && *a == ip && *port == c.remote_port)
        {
            continue;
        }
        let Some(domains) = resolved.get(&ip) else {
            continue;
        };
        let p = procs.get(&c.pid);
        let name = p.map(|p| p.name.as_str()).unwrap_or("");
        let browser = BROWSERS.iter().any(|b| name.eq_ignore_ascii_case(b));
        for (domain, ind, info) in domains {
            attributed.insert(domain.to_ascii_lowercase());
            let hit = (
                DomainConnHit {
                    pid: c.pid,
                    process: name,
                    exe: p.and_then(|p| p.exe.as_deref()),
                    remote: format!("{}:{}", c.remote_addr, c.remote_port),
                    domain,
                    indicator: ind,
                    source: &info.source,
                    malware: &info.malware,
                    confidence: info.confidence,
                },
                *info,
            );
            if browser {
                by_browser.push(hit);
            } else {
                by_process.push(hit);
            }
        }
    }
    for (hits, sev, what) in [
        (
            by_process,
            Severity::Alert,
            "Process connected to the address of a known botnet C2 domain",
        ),
        (
            by_browser,
            Severity::Warn,
            "Browser connected to the address of a known botnet C2 domain (a shared CDN address can also serve other sites)",
        ),
    ] {
        if hits.is_empty() {
            continue;
        }
        let fam = families(hits.iter().map(|h| h.1));
        let data: Vec<&DomainConnHit> = hits.iter().map(|h| &h.0).collect();
        out.push(
            Finding::new(
                CAT,
                sev,
                format!("{what}: {fam} ({} connections)", data.len()),
            )
            .with_mitre(vec!["T1071".into(), "T1071.004".into()])
            .with_data(&data),
        );
    }

    seen.retain(|name, _| !attributed.contains(name));
    if !seen.is_empty() {
        let fam = families(seen.values().map(|h| h.1));
        let data: Vec<&DnsHit> = seen.values().map(|h| &h.0).collect();
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "DNS cache contains known botnet C2 domains: {fam} ({} entries)",
                    data.len()
                ),
            )
            .with_mitre(vec!["T1071.004".into()])
            .with_data(&data),
        );
    }
    out
}

#[derive(Serialize)]
struct DriverHit<'a> {
    name: &'a str,
    path: &'a str,
    sha256: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    listed_as: &'a str,
}

/// Загруженные драйверы из списка LOLDrivers: вредоносный — ALERT
/// (руткит), уязвимый — WARN (BYOVD: ими отключают защиту из ядра, но
/// такие драйверы ставят и обычные утилиты разгона и мониторинга).
fn drivers(snapshot: &SystemSnapshot, iocs: &IocSet) -> Vec<Finding> {
    let mut malicious = Vec::new();
    let mut vulnerable = Vec::new();
    for d in &snapshot.drivers {
        if d.sha256.is_empty() {
            continue;
        }
        let Some(info) = iocs.drivers.get(&d.sha256.to_ascii_lowercase()) else {
            continue;
        };
        let hit = DriverHit {
            name: &d.name,
            path: &d.path,
            sha256: &d.sha256,
            listed_as: &info.malware,
        };
        if info.threat.contains("malicious") {
            malicious.push(hit);
        } else {
            vulnerable.push(hit);
        }
    }
    let names = |v: &[DriverHit]| v.iter().map(|h| h.name).collect::<Vec<_>>().join(", ");
    let mut out = Vec::new();
    if !malicious.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Alert,
                format!(
                    "Known malicious kernel driver loaded: {}",
                    names(&malicious)
                ),
            )
            .with_mitre(vec!["T1014".into(), "T1543.003".into()])
            .with_data(&malicious),
        );
    }
    if !vulnerable.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Known vulnerable kernel driver loaded (BYOVD): {} — legitimate tuning and monitoring tools ship some of these, but attackers load them to disable security software",
                    names(&vulnerable)
                ),
            )
            .with_mitre(vec!["T1068".into(), "T1562.001".into()])
            .with_data(&vulnerable),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{Connection, DnsEntry, ProcessInfo};

    fn set() -> IocSet {
        let mut s = IocSet {
            updated: Some(chrono::Local::now()),
            ..Default::default()
        };
        s.ips.insert(
            "45.155.205.10".into(),
            IocInfo {
                source: "ThreatFox".into(),
                malware: "Cobalt Strike".into(),
                confidence: 100,
                port: Some(443),
                ..Default::default()
            },
        );
        s.domains.insert(
            "evil-example.net".into(),
            IocInfo {
                source: "ThreatFox".into(),
                malware: "AsyncRAT".into(),
                confidence: 75,
                ..Default::default()
            },
        );
        s
    }

    fn conn(addr: &str, port: u16, state: TcpState) -> Connection {
        Connection {
            pid: 42,
            local_addr: "10.0.0.2".into(),
            local_port: 50000,
            remote_addr: addr.into(),
            remote_port: port,
            state,
        }
    }

    #[test]
    fn connections_and_dns() {
        let mut snap = SystemSnapshot::default();
        snap.processes.push(ProcessInfo {
            pid: 42,
            name: "rundll32.exe".into(),
            ..Default::default()
        });
        snap.connections = vec![
            conn("45.155.205.10", 443, TcpState::Established),
            conn("::ffff:45.155.205.10", 8080, TcpState::Established),
            conn("45.155.205.10", 443, TcpState::Listen),
            conn("8.8.8.8", 443, TcpState::Established),
        ];
        snap.dns = vec![
            DnsEntry {
                entry: "c2.Evil-Example.net.".into(),
                name: "c2.evil-example.net".into(),
                data: "45.155.205.11".into(),
                ttl: 60,
            },
            DnsEntry {
                entry: "example.net".into(),
                name: "example.net".into(),
                data: "1.1.1.1".into(),
                ttl: 60,
            },
        ];
        let f = check(&snap, &set());
        assert_eq!(f.len(), 3, "{f:#?}");
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].message.contains("Cobalt Strike (1 connections)"));
        assert_eq!(f[0].data[0]["process"], "rundll32.exe");
        assert_eq!(f[1].severity, Severity::Warn);
        assert_eq!(f[2].severity, Severity::Warn);
        assert!(f[2].message.contains("AsyncRAT (1 entries)"));
        assert_eq!(f[2].data[0]["indicator"], "evil-example.net");
    }

    #[test]
    fn c2_domain_is_tied_to_the_connecting_process() {
        let mut snap = SystemSnapshot::default();
        for (pid, name) in [(42, "rundll32.exe"), (7, "chrome.exe"), (9, "svchost.exe")] {
            snap.processes.push(ProcessInfo {
                pid,
                name: name.into(),
                ..Default::default()
            });
        }
        let mut c = conn("::ffff:198.51.100.20", 443, TcpState::Established);
        c.pid = 42;
        let mut b = conn("198.51.100.20", 443, TcpState::Established);
        b.pid = 7;
        // Другой адрес — не связан
        let mut other = conn("198.51.100.21", 443, TcpState::Established);
        other.pid = 9;
        snap.connections = vec![c, b, other];
        snap.dns = vec![
            DnsEntry {
                entry: "cdn.evil-example.net".into(),
                name: "cdn.evil-example.net".into(),
                data: "198.51.100.20".into(),
                ttl: 60,
            },
            // Запрошен, но никто не подключён: остаётся находкой по кэшу
            DnsEntry {
                entry: "mail.evil-example.net".into(),
                name: "mail.evil-example.net".into(),
                data: "203.0.113.99".into(),
                ttl: 60,
            },
        ];
        let f = check(&snap, &set());
        let alert = f
            .iter()
            .find(|f| f.message.starts_with("Process connected"))
            .unwrap();
        assert_eq!(alert.severity, Severity::Alert);
        assert_eq!(alert.data[0]["process"], "rundll32.exe");
        assert_eq!(alert.data[0]["domain"], "cdn.evil-example.net");
        let browser = f
            .iter()
            .find(|f| f.message.starts_with("Browser connected"))
            .unwrap();
        assert_eq!(browser.severity, Severity::Warn);
        let dns = f
            .iter()
            .find(|f| f.message.starts_with("DNS cache"))
            .unwrap();
        assert!(dns.message.ends_with("(1 entries)"), "{}", dns.message);
        assert_eq!(dns.data[0]["name"], "mail.evil-example.net");
    }

    #[test]
    fn sinkholed_domain_does_not_blame_local_connections() {
        for stub in [
            "127.0.0.1",
            "0.0.0.0",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            let snap = SystemSnapshot {
                connections: vec![conn(stub, 443, TcpState::Established)],
                dns: vec![DnsEntry {
                    entry: "c2.evil-example.net".into(),
                    name: "c2.evil-example.net".into(),
                    data: stub.into(),
                    ttl: 60,
                }],
                ..Default::default()
            };
            let f = check(&snap, &set());
            // Запрос имени остаётся находкой, соединения — нет
            assert_eq!(f.len(), 1, "{stub}: {f:#?}");
            assert_eq!(f[0].severity, Severity::Warn);
            assert!(f[0].message.starts_with("DNS cache"), "{stub}");
        }
        for real in ["198.51.100.20", "172.32.0.1", "100.128.0.1", "2001:db8::1"] {
            assert!(is_attributable(real.parse().unwrap()), "{real}");
        }
    }

    #[test]
    fn listed_drivers() {
        use smoky_core::snapshot::DriverInfo;
        let mut s = set();
        let info = |threat: &str| IocInfo {
            source: "LOLDrivers".into(),
            malware: "x.sys".into(),
            threat: threat.into(),
            confidence: 100,
            ..Default::default()
        };
        s.drivers.insert("a".repeat(64), info("vulnerable driver"));
        s.drivers.insert("b".repeat(64), info("malicious"));
        let mut snap = SystemSnapshot::default();
        let drv = |name: &str, sha: String| DriverInfo {
            name: name.into(),
            path: format!(r"C:\Windows\System32\drivers\{name}"),
            sha256: sha,
        };
        snap.drivers = vec![
            drv("RTCore64.sys", "A".repeat(64)),
            drv("evil.sys", "b".repeat(64)),
            drv("ok.sys", "c".repeat(64)),
            drv("locked.sys", String::new()),
        ];
        let f = check(&snap, &s);
        let sev: Vec<Severity> = f.iter().map(|x| x.severity).collect();
        assert_eq!(sev, [Severity::Alert, Severity::Warn], "{f:#?}");
        assert!(f[0].message.contains("evil.sys"));
        assert!(f[1].message.contains("RTCore64.sys"));
    }

    #[test]
    fn empty_and_stale() {
        let snap = SystemSnapshot::default();
        let f = check(&snap, &IocSet::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        let mut s = set();
        s.updated = Some(chrono::Local::now() - chrono::Duration::days(30));
        let f = check(&snap, &s);
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("30 days old"));
    }
}
