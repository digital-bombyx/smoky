//! WMI-подписки, BITS, Defender, события безопасности и конфигурация
//! защиты (RDP, администраторы, фаервол). Порт `Invoke-IRAdditionalChecks`
//! (часть) и `Invoke-IRDefenseChecks` из IRScout.

use serde::Serialize;
use smoky_core::snapshot::{SecurityEvent, SystemSnapshot};
use smoky_core::{Finding, Rules, Severity};
use std::collections::BTreeMap;

fn mitre(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

fn info(category: &str, message: impl Into<String>) -> Finding {
    Finding::new(category, Severity::Info, message)
}

/// WMI-подписки на события (T1546.003). Системные из `wmi_whitelist`
/// пропускаем, остальное — ALERT, как в IRScout.
pub fn wmi(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    let wl = &rules.persistence.wmi_whitelist;
    let listed = |name: &str| wl.iter().any(|w| w.eq_ignore_ascii_case(name));
    let mentions = |s: &str| {
        let s = s.to_lowercase();
        wl.iter().any(|w| s.contains(&w.to_lowercase()))
    };
    let w = &snapshot.wmi;
    let filters: Vec<_> = w.filters.iter().filter(|f| !listed(&f.name)).collect();
    let consumers: Vec<_> = w.consumers.iter().filter(|c| !listed(&c.name)).collect();
    let bindings: Vec<_> = w
        .bindings
        .iter()
        .filter(|b| !mentions(&b.filter) && !mentions(&b.consumer))
        .collect();

    let total = filters.len() + consumers.len() + bindings.len();
    if total == 0 {
        return vec![info(
            "WMI Subscriptions",
            "No WMI event subscriptions found",
        )];
    }
    #[derive(Serialize)]
    struct Data<'a, F, C, B> {
        filters: &'a [F],
        consumers: &'a [C],
        bindings: &'a [B],
    }
    vec![Finding::new(
        "WMI Subscriptions",
        Severity::Alert,
        format!(
            "WMI event subscriptions detected — common persistence mechanism ({total} objects)"
        ),
    )
    .with_mitre(mitre(&["T1546.003"]))
    .with_data(Data {
        filters: &filters,
        consumers: &consumers,
        bindings: &bindings,
    })]
}

/// Задания BITS (T1197): загрузки с апдейт-CDN (Chrome/Edge/Windows) —
/// INFO, остальное — WARN.
pub fn bits(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    let jobs = &snapshot.bits;
    if jobs.is_empty() {
        return vec![info("BITS Jobs", "No active BITS jobs")];
    }
    let re = &rules.persistence.bits_url_whitelist;
    let (known, unknown): (Vec<_>, Vec<_>) = jobs
        .iter()
        .partition(|j| j.files.iter().any(|f| re.is_match(f)));
    let mut out = Vec::new();
    if !unknown.is_empty() {
        out.push(
            Finding::new(
                "BITS Jobs",
                Severity::Warn,
                format!(
                    "BITS job(s) with non-update-CDN source ({}) — used for stealthy download/persistence",
                    unknown.len()
                ),
            )
            .with_mitre(mitre(&["T1197"]))
            .with_data(&unknown),
        );
    }
    if !known.is_empty() {
        out.push(
            info(
                "BITS Jobs",
                format!(
                    "BITS jobs from known update CDNs ({}) — Chrome/Edge/Windows updates, normal",
                    known.len()
                ),
            )
            .with_mitre(mitre(&["T1197"]))
            .with_data(&known),
        );
    }
    out
}

/// Сторонние антивирусы из Центра безопасности (всё, что не Defender).
fn third_party_av(snapshot: &SystemSnapshot) -> Vec<&str> {
    snapshot
        .defense
        .av_products
        .iter()
        .map(String::as_str)
        .filter(|n| !n.to_lowercase().contains("defender"))
        .collect()
}

/// Состояние Defender и его исключения (T1562.001).
///
/// Отличие от IRScout: если в Центре безопасности зарегистрирован
/// сторонний антивирус, выключенный Defender — это норма (INFO).
pub fn defender(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    let d = &snapshot.defense;
    let other_av = third_party_av(snapshot);
    let mut out = Vec::new();

    match &d.defender {
        None if !other_av.is_empty() => out.push(info(
            "Defender",
            format!(
                "Defender is not active — third-party antivirus registered: {}",
                other_av.join(", ")
            ),
        )),
        None => out.push(
            Finding::new(
                "Defender",
                Severity::Warn,
                "Defender status unavailable — may be replaced or stopped",
            )
            .with_mitre(mitre(&["T1562.001"])),
        ),
        Some(s) => {
            if !s.realtime_enabled {
                out.push(if other_av.is_empty() {
                    Finding::new(
                        "Defender",
                        Severity::Alert,
                        "Real-time protection is DISABLED",
                    )
                    .with_mitre(mitre(&["T1562.001"]))
                } else {
                    info(
                        "Defender",
                        format!(
                            "Defender real-time protection is off — third-party antivirus registered: {}",
                            other_av.join(", ")
                        ),
                    )
                });
            }
            if !s.tamper_protected && s.realtime_enabled {
                out.push(
                    Finding::new("Defender", Severity::Warn, "Tamper Protection is DISABLED")
                        .with_mitre(mitre(&["T1562.001"])),
                );
            }
            let max_age = rules.max_signature_age_days;
            let stale = s.signature_age_days.filter(|&a| a > max_age);
            if let (Some(age), true) = (stale, s.realtime_enabled) {
                out.push(Finding::new(
                    "Defender",
                    Severity::Warn,
                    format!("Antivirus signatures are {age} days old — update Defender"),
                ));
            }
            if s.realtime_enabled && s.tamper_protected && stale.is_none() {
                out.push(info(
                    "Defender",
                    "Defender real-time protection and tamper protection are active",
                ));
            }
        }
    }

    match &d.exclusions {
        Some(e) if e.total() > 0 => out.push(
            Finding::new(
                "Defender Exclusions",
                Severity::Warn,
                format!(
                    "Defender exclusions configured ({}) — verify each one is yours",
                    e.total()
                ),
            )
            .with_mitre(mitre(&["T1562.001"]))
            .with_data(e),
        ),
        Some(_) => out.push(info(
            "Defender Exclusions",
            "No Defender exclusions configured",
        )),
        None if !snapshot.is_admin => out.push(info(
            "Defender Exclusions",
            "Defender exclusions not checked — run as administrator",
        )),
        // Defender не ответил — об этом уже сказано выше
        None if d.defender.is_none() => {}
        None => out.push(Finding::new(
            "Defender Exclusions",
            Severity::Warn,
            "Cannot read Defender preferences",
        )),
    }
    out
}

fn event_description(id: u32) -> &'static str {
    match id {
        1102 => "Audit log cleared",
        4624 => "Successful logon",
        4625 => "Failed logon",
        4648 => "Logon with explicit credentials",
        4672 => "Special privileges assigned",
        4688 => "New process created",
        4697 => "Service installed",
        4698 => "Scheduled task created",
        4720 => "User account created",
        4722 => "User account enabled",
        4723 => "Password change attempt",
        4724 => "Password reset attempt",
        4725 => "User account disabled",
        4726 => "User account deleted",
        4738 => "User account changed",
        5140 => "Network share accessed",
        7045 => "New service installed",
        _ => "",
    }
}

/// Порог неудачных входов за окно, после которого — подозрение на перебор.
const BRUTE_FORCE_THRESHOLD: usize = 10;

/// События безопасности за последние 24 часа: сводка, перебор паролей
/// (T1110), новые учётные записи (T1136.001), очистка журнала (T1070.001).
pub fn events(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let Some(events) = &snapshot.events else {
        return vec![if snapshot.is_admin {
            Finding::new(
                "Security Events",
                Severity::Warn,
                "Security event log unavailable",
            )
        } else {
            info(
                "Security Events",
                "Security event log not checked — run as administrator",
            )
        }];
    };
    if events.is_empty() {
        return vec![info(
            "Security Events",
            "No critical security events in last 24h",
        )];
    }

    #[derive(Serialize)]
    struct Row {
        event_id: u32,
        count: usize,
        description: String,
    }
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for e in events {
        *counts.entry(e.id).or_default() += 1;
    }
    let mut summary: Vec<Row> = counts
        .into_iter()
        .map(|(id, count)| Row {
            event_id: id,
            count,
            description: match event_description(id) {
                "" => format!("Event ID {id}"),
                d => d.to_string(),
            },
        })
        .collect();
    summary.sort_by(|a, b| b.count.cmp(&a.count).then(a.event_id.cmp(&b.event_id)));
    summary.truncate(15);

    let mut out = vec![info(
        "Security Events",
        format!("Top security events in last 24h ({} total)", events.len()),
    )
    .with_data(&summary)];

    let of = |id: u32| -> Vec<&SecurityEvent> { events.iter().filter(|e| e.id == id).collect() };

    let cleared = of(1102);
    if !cleared.is_empty() {
        out.push(
            Finding::new(
                "Log Tampering",
                Severity::Alert,
                format!(
                    "Security event log was cleared in last 24h ({})",
                    cleared.len()
                ),
            )
            .with_mitre(mitre(&["T1070.001"]))
            .with_data(&cleared),
        );
    }

    let failed = of(4625);
    if failed.len() > BRUTE_FORCE_THRESHOLD {
        out.push(
            Finding::new(
                "Brute Force Detection",
                Severity::Alert,
                format!(
                    "Possible brute-force attack: {} failed logins in last 24h",
                    failed.len()
                ),
            )
            .with_mitre(mitre(&["T1110"]))
            .with_data(failed.iter().take(20).collect::<Vec<_>>()),
        );
    }

    let created = of(4720);
    if !created.is_empty() {
        out.push(
            Finding::new(
                "Account Changes",
                Severity::Warn,
                format!(
                    "New user account(s) created in last 24h ({})",
                    created.len()
                ),
            )
            .with_mitre(mitre(&["T1136.001"]))
            .with_data(&created),
        );
    }
    out
}

/// RDP, локальные администраторы, Windows Firewall.
pub fn config(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    let d = &snapshot.defense;
    let mut out = Vec::new();

    if let Some(rdp) = &d.rdp {
        out.push(if rdp.enabled {
            let nla = if rdp.nla_required {
                "NLA required"
            } else {
                "NLA NOT required — weaker"
            };
            Finding::new("RDP", Severity::Warn, format!("RDP is ENABLED ({nla})"))
                .with_mitre(mitre(&["T1021.001"]))
                .with_data(rdp)
        } else {
            info("RDP", "RDP is disabled")
        });
    }

    if !d.local_admins.is_empty() {
        out.push(
            info(
                "Local Admins",
                format!(
                    "Members of local Administrators group ({}) — verify the list",
                    d.local_admins.len()
                ),
            )
            .with_data(&d.local_admins),
        );
    }
    if d.builtin_admin_enabled {
        out.push(
            Finding::new(
                "Local Admins",
                Severity::Warn,
                "Built-in Administrator account (RID 500) is ENABLED",
            )
            .with_mitre(mitre(&["T1078.001"])),
        );
    }

    // Выключенный Windows Firewall — ALERT, если только не работает
    // известный сторонний фаервол (зарегистрирован или запущен процесс).
    let disabled: Vec<_> = d.firewall_profiles.iter().filter(|p| !p.enabled).collect();
    let mut third_party: Vec<String> = d.firewall_products.clone();
    for p in &snapshot.processes {
        if rules.third_party_firewalls.contains(&p.base_name()) && !third_party.contains(&p.name) {
            third_party.push(p.name.clone());
        }
    }

    if !disabled.is_empty() {
        let names: Vec<_> = disabled.iter().map(|p| p.name.as_str()).collect();
        let names = names.join(", ");
        out.push(if third_party.is_empty() {
            Finding::new(
                "Firewall",
                Severity::Alert,
                format!("Windows Firewall DISABLED ({names}) and no third-party firewall detected — host is exposed"),
            )
            .with_mitre(mitre(&["T1562.004"]))
            .with_data(&disabled)
        } else {
            #[derive(Serialize)]
            struct Data<'a, P> {
                disabled_profiles: &'a [P],
                third_party: &'a [String],
            }
            info(
                "Firewall",
                format!(
                    "Windows Firewall disabled ({names}) — third-party firewall active: {}",
                    third_party.join(", ")
                ),
            )
            .with_data(Data {
                disabled_profiles: &disabled,
                third_party: &third_party,
            })
        });
        // Правила имеют смысл только при включённом Windows Firewall
        return out;
    }
    if !d.firewall_profiles.is_empty() {
        out.push(info("Firewall", "All Windows Firewall profiles enabled"));
    }

    let user_writable = |p: &str| {
        let p = p.to_lowercase();
        [r"\temp\", r"\appdata\", r"\users\public\", r"\downloads\"]
            .iter()
            .any(|s| p.contains(s))
    };
    let risky = |p: &str| {
        let p = p.to_lowercase();
        p.contains(r"\temp\") || p.contains(r"\downloads\")
    };
    let (temp, other): (Vec<_>, Vec<_>) = d
        .firewall_inbound_allow
        .iter()
        .filter(|r| user_writable(&r.program))
        .partition(|r| risky(&r.program));
    if !temp.is_empty() {
        out.push(
            Finding::new(
                "Firewall",
                Severity::Warn,
                format!(
                    "Inbound-allow firewall rule(s) for programs in Temp/Downloads ({})",
                    temp.len()
                ),
            )
            .with_mitre(mitre(&["T1562.004"]))
            .with_data(&temp),
        );
    }
    if !other.is_empty() {
        out.push(
            info(
                "Firewall",
                format!(
                    "Inbound-allow rules for programs in AppData/Public ({}) — common for messengers, verify",
                    other.len()
                ),
            )
            .with_data(&other),
        );
    }
    if temp.is_empty() && other.is_empty() && !d.firewall_profiles.is_empty() {
        out.push(info(
            "Firewall",
            "No inbound-allow rules for user-writable paths",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{
        BitsJob, DefenderExclusions, DefenderStatus, FirewallProfile, FirewallRule, ProcessInfo,
        RdpInfo, WmiBinding, WmiConsumer, WmiFilter,
    };

    fn rules() -> Rules {
        Rules::builtin()
    }

    fn healthy_defender() -> DefenderStatus {
        DefenderStatus {
            antivirus_enabled: true,
            realtime_enabled: true,
            tamper_protected: true,
            signature_age_days: Some(0),
        }
    }

    #[test]
    fn wmi_system_entries_ignored() {
        let mut s = SystemSnapshot::default();
        s.wmi.filters.push(WmiFilter {
            name: "SCM Event Log Filter".into(),
            ..Default::default()
        });
        s.wmi.bindings.push(WmiBinding {
            filter: r#"__EventFilter.Name="SCM Event Log Filter""#.into(),
            consumer: r#"NTEventLogEventConsumer.Name="SCM Event Log Consumer""#.into(),
        });
        let f = wmi(&s, &rules());
        assert_eq!(f[0].severity, Severity::Info);

        s.wmi.consumers.push(WmiConsumer {
            name: "Updater".into(),
            kind: "CommandLineEventConsumer".into(),
            command: "powershell -enc AAAA".into(),
        });
        let f = wmi(&s, &rules());
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].message.contains("(1 objects)"));
    }

    #[test]
    fn bits_split_by_cdn() {
        let mut s = SystemSnapshot::default();
        assert_eq!(bits(&s, &rules())[0].message, "No active BITS jobs");
        s.bits = vec![
            BitsJob {
                name: "Chrome Component Updater".into(),
                state: "Transferred".into(),
                files: vec!["http://edgedl.me.gvt1.com/edgedl/x.crx".into()],
            },
            BitsJob {
                name: "x".into(),
                state: "Transferring".into(),
                files: vec!["http://evil.example/payload.exe".into()],
            },
        ];
        let f = bits(&s, &rules());
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Warn);
        assert_eq!(f[1].severity, Severity::Info);
    }

    #[test]
    fn defender_states() {
        let r = rules();
        let mut s = SystemSnapshot {
            is_admin: true,
            ..Default::default()
        };
        s.defense.defender = Some(healthy_defender());
        s.defense.exclusions = Some(DefenderExclusions::default());
        let f = defender(&s, &r);
        assert!(f.iter().all(|f| f.severity == Severity::Info));

        // Real-time выключен и стороннего антивируса нет — ALERT
        s.defense.defender.as_mut().unwrap().realtime_enabled = false;
        let f = defender(&s, &r);
        assert_eq!(f[0].severity, Severity::Alert);

        // ...а с Kaspersky в Центре безопасности — INFO
        s.defense.av_products = vec!["Windows Defender".into(), "Kaspersky".into()];
        let f = defender(&s, &r);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].message.contains("Kaspersky"));

        // Устаревшие базы и исключения — WARN
        s.defense.av_products.clear();
        s.defense.defender = Some(DefenderStatus {
            signature_age_days: Some(30),
            ..healthy_defender()
        });
        s.defense.exclusions = Some(DefenderExclusions {
            paths: vec![r"C:\Tools".into()],
            ..Default::default()
        });
        let f = defender(&s, &r);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.severity == Severity::Warn));
    }

    #[test]
    fn exclusions_without_admin_is_info() {
        let mut s = SystemSnapshot::default();
        s.defense.defender = Some(healthy_defender());
        let f = defender(&s, &rules());
        assert!(f.iter().all(|f| f.severity == Severity::Info));
        assert!(f[1].message.contains("run as administrator"));
    }

    fn ev(id: u32) -> SecurityEvent {
        SecurityEvent {
            id,
            ..Default::default()
        }
    }

    #[test]
    fn events_brute_force_and_clear() {
        let mut s = SystemSnapshot::default();
        assert_eq!(events(&s)[0].severity, Severity::Info);

        let mut list: Vec<_> = (0..11).map(|_| ev(4625)).collect();
        list.extend([ev(4624), ev(4624), ev(1102), ev(4720)]);
        s.events = Some(list);
        let f = events(&s);
        let sev: Vec<_> = f
            .iter()
            .map(|f| (f.category.as_str(), f.severity))
            .collect();
        assert_eq!(
            sev,
            vec![
                ("Security Events", Severity::Info),
                ("Log Tampering", Severity::Alert),
                ("Brute Force Detection", Severity::Alert),
                ("Account Changes", Severity::Warn),
            ]
        );
        assert_eq!(f[0].data[0]["event_id"], 4625);
        assert_eq!(f[0].data[0]["description"], "Failed logon");
    }

    #[test]
    fn firewall_off_with_and_without_third_party() {
        let r = rules();
        let mut s = SystemSnapshot::default();
        s.defense.firewall_profiles = vec![
            FirewallProfile {
                name: "Domain".into(),
                enabled: true,
            },
            FirewallProfile {
                name: "Public".into(),
                enabled: false,
            },
        ];
        let f = config(&s, &r);
        assert_eq!(f[0].severity, Severity::Alert);

        s.processes.push(ProcessInfo {
            pid: 10,
            name: "simplewall.exe".into(),
            ..Default::default()
        });
        let f = config(&s, &r);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].message.contains("simplewall.exe"));
    }

    #[test]
    fn firewall_rules_rdp_admins() {
        let r = rules();
        let mut s = SystemSnapshot::default();
        s.defense.rdp = Some(RdpInfo {
            enabled: true,
            nla_required: false,
        });
        s.defense.builtin_admin_enabled = true;
        s.defense.local_admins = vec![r"PC\Administrator".into(), r"PC\user".into()];
        s.defense.firewall_profiles = vec![FirewallProfile {
            name: "Private".into(),
            enabled: true,
        }];
        let rule = |p: &str| FirewallRule {
            name: "x".into(),
            program: p.into(),
            profile: "Any".into(),
        };
        s.defense.firewall_inbound_allow = vec![
            rule(r"C:\Users\u\Downloads\nc.exe"),
            rule(r"C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe"),
            rule(r"C:\Program Files\App\app.exe"),
        ];
        let f = config(&s, &r);
        let got: Vec<_> = f
            .iter()
            .map(|f| (f.category.as_str(), f.severity))
            .collect();
        assert_eq!(
            got,
            vec![
                ("RDP", Severity::Warn),
                ("Local Admins", Severity::Info),
                ("Local Admins", Severity::Warn),
                ("Firewall", Severity::Info),
                ("Firewall", Severity::Warn),
                ("Firewall", Severity::Info),
            ]
        );
        assert!(f[0].message.contains("NLA NOT required"));
    }
}
