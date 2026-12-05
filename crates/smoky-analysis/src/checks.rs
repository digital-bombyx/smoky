//! Дополнительные проверки и точки закрепления. Порт
//! `Invoke-IRAdditionalChecks` и `Invoke-IRPersistenceChecks` из IRScout:
//! DNS, именованные каналы, Prefetch, задачи, службы, автозапуск, Winlogon,
//! IFEO, папки автозагрузки, профили PowerShell, COM в HKCU.
//!
//! Ещё не перенесено (нужен COM/WMI или журнал событий): WMI-подписки,
//! Defender, события безопасности, BITS.

use crate::process::is_suspicious_service;
use crate::FileInspector;
use serde::Serialize;
use smoky_core::snapshot::{DnsEntry, IfeoEntry, PrefetchEntry, SystemSnapshot};
use smoky_core::{Finding, Rules, Severity};
use std::collections::BTreeMap;

fn mitre(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

fn info(category: &str, message: impl Into<String>) -> Finding {
    Finding::new(category, Severity::Info, message)
}

/// DNS: DGA-признаки (длинные случайные метки, цифры) — WARN;
/// совпадение только по редкому TLD — INFO (слабый сигнал сам по себе).
pub fn dns(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "DNS Analysis";
    let net = &rules.network;
    // Имя без завершающей точки: WMI отдаёт `host.xyz.`, а шаблон TLD
    // привязан к концу строки
    let host = |e: &DnsEntry| e.entry.trim_end_matches('.').to_string();
    let is_dga = |e: &DnsEntry| {
        let h = host(e);
        net.dga_dns.is_match(&h) || h.chars().count() > 52
    };

    // Уникальные по запрошенному имени, без заглушек 0.0.0.0 (hosts-блокировки)
    // и без обратных зон (*.in-addr.arpa, *.ip6.arpa: длинные цепочки цифр —
    // это адрес, а не DGA)
    let mut unique: BTreeMap<&str, &DnsEntry> = BTreeMap::new();
    for e in &snapshot.dns {
        let h = host(e);
        if e.ttl > 0
            && e.data != "0.0.0.0"
            && !h.to_lowercase().ends_with(".arpa")
            && (net.suspicious_dns.is_match(&h) || is_dga(e))
        {
            unique.entry(e.entry.as_str()).or_insert(e);
        }
    }
    let (dga, tld): (Vec<&DnsEntry>, Vec<&DnsEntry>) =
        unique.values().copied().partition(|e| is_dga(e));

    let mut out = Vec::new();
    if !dga.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "DGA-like DNS entries detected — possible C2 beaconing ({} entries)",
                    dga.len()
                ),
            )
            .with_mitre(mitre(&["T1071.004", "T1568.002"]))
            .with_data(&dga),
        );
    }
    if !tld.is_empty() {
        out.push(
            info(
                CAT,
                format!(
                    "DNS entries in uncommon TLDs ({}) — weak signal, review if correlated",
                    tld.len()
                ),
            )
            .with_mitre(mitre(&["T1071.004"]))
            .with_data(&tld),
        );
    }
    if unique.is_empty() {
        out.push(info(CAT, "No suspicious DNS entries found"));
    }
    out
}

#[derive(Serialize)]
struct PipeHit<'a> {
    pipe_name: &'a str,
    matched_prefix: &'a str,
}

/// Именованные каналы с префиксами C2-фреймворков (Cobalt Strike и т.п.).
pub fn pipes(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "Named Pipes";
    let net = &rules.network;
    let hits: Vec<PipeHit> = snapshot
        .pipes
        .iter()
        .filter_map(|p| {
            let prefix = net.c2_pipe_prefixes.iter().find(|re| re.is_match(p))?;
            (!net.pipe_whitelist.iter().any(|re| re.is_match(p))).then(|| PipeHit {
                pipe_name: p,
                // Шаблон хранится с префиксом (?i) — показываем исходный
                matched_prefix: prefix.as_str().trim_start_matches("(?i)"),
            })
        })
        .collect();
    if hits.is_empty() {
        vec![info(CAT, "No suspicious named pipes found")]
    } else {
        vec![Finding::new(
            CAT,
            Severity::Alert,
            format!(
                "Suspicious named pipes detected — possible C2 framework ({} pipes)",
                hits.len()
            ),
        )
        .with_mitre(mitre(&["T1071", "T1573"]))
        .with_data(&hits)]
    }
}

/// Prefetch: запуски LOLBin за последние 24 ч. certutil/mshta и т.п. — WARN,
/// powershell/cmd — INFO.
pub fn prefetch(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "Prefetch Analysis";
    let Some(now) = snapshot.collected_at else {
        return Vec::new();
    };
    let since = now - chrono::Duration::hours(24);
    let pr = &rules.processes;
    let recent: Vec<&PrefetchEntry> = snapshot
        .prefetch
        .iter()
        .filter(|p| p.last_write > since && pr.prefetch_watch.contains(&p.exe_name.to_lowercase()))
        .collect();
    let (high, low): (Vec<&PrefetchEntry>, Vec<&PrefetchEntry>) = recent
        .iter()
        .partition(|p| pr.high_risk_lolbins.contains(&p.exe_name.to_lowercase()));

    let mut out = Vec::new();
    if !high.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "High-risk LOLBin execution in last 24h ({} items)",
                    high.len()
                ),
            )
            .with_mitre(mitre(&["T1059", "T1218"]))
            .with_data(&high),
        );
    }
    if !low.is_empty() {
        out.push(
            info(
                CAT,
                format!(
                    "Common shell execution in last 24h: powershell/cmd ({} items)",
                    low.len()
                ),
            )
            .with_mitre(mitre(&["T1059"]))
            .with_data(&low),
        );
    }
    if recent.is_empty() {
        out.push(
            info(CAT, "No suspicious recent LOLBin executions in Prefetch")
                .with_data(snapshot.prefetch.iter().take(20).collect::<Vec<_>>()),
        );
    }
    out
}

/// Раскрыть `%windir%` и `%SystemRoot%` в пути (в XML задач они не раскрыты).
fn expand_windir(s: &str, system_root: &str) -> String {
    let mut out = s.to_string();
    for var in ["%windir%", "%systemroot%"] {
        while let Some(pos) = out.to_lowercase().find(var) {
            out.replace_range(pos..pos + var.len(), system_root);
        }
    }
    out
}

/// Первый токен командной строки (путь к exe), без кавычек.
fn first_token(cmd: &str) -> String {
    let cmd = cmd.trim();
    if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default().to_string()
    } else {
        cmd.split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string()
    }
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Задачи планировщика, службы, Run-ключи.
pub fn tasks_services_autoruns(
    snapshot: &SystemSnapshot,
    rules: &Rules,
    files: &dyn FileInspector,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let sr = &snapshot.env.system_root;

    let non_std: Vec<_> = snapshot
        .tasks
        .iter()
        .filter(|t| {
            let action = expand_windir(&t.actions, sr);
            let action = action.trim_start_matches('"');
            !t.actions.is_empty()
                && !starts_with_ci(action, &format!(r"{sr}\System32\"))
                && !starts_with_ci(action, &format!(r"{sr}\explorer.exe"))
                && !rules
                    .persistence
                    .task_whitelist
                    .iter()
                    .any(|re| re.is_match(&t.name))
        })
        .collect();
    // Задачи, чья программа имеет валидную подпись (обновления Visual Studio,
    // браузеров и т.п.), — INFO; неподписанные — WARN, как в IRScout
    #[derive(Serialize)]
    struct TaskHit<'a> {
        #[serde(flatten)]
        task: &'a smoky_core::snapshot::ScheduledTask,
        signature: smoky_core::snapshot::SignatureInfo,
    }
    let (signed, unsigned): (Vec<TaskHit>, Vec<TaskHit>) = non_std
        .into_iter()
        .map(|task| {
            let first = task.actions.split("; ").next().unwrap_or_default();
            let exe = expand_windir(first.trim().trim_matches('"'), sr);
            TaskHit {
                task,
                signature: files.signature(&exe),
            }
        })
        .partition(|h| h.signature.trusted);
    if !unsigned.is_empty() {
        out.push(
            Finding::new(
                "Scheduled Tasks",
                Severity::Warn,
                format!("Non-standard scheduled tasks found ({})", unsigned.len()),
            )
            .with_mitre(mitre(&["T1053.005"]))
            .with_data(&unsigned),
        );
    }
    if !signed.is_empty() {
        out.push(
            info(
                "Scheduled Tasks",
                format!(
                    "Non-standard scheduled tasks with signed programs ({}) — likely updaters",
                    signed.len()
                ),
            )
            .with_mitre(mitre(&["T1053.005"]))
            .with_data(&signed),
        );
    }
    if unsigned.is_empty() && signed.is_empty() {
        out.push(info(
            "Scheduled Tasks",
            "No non-standard scheduled tasks found",
        ));
    }

    let susp: Vec<_> = snapshot
        .services
        .iter()
        .filter(|s| is_suspicious_service(s))
        .collect();
    out.push(if susp.is_empty() {
        info("Windows Services", "No suspicious services found")
    } else {
        Finding::new(
            "Windows Services",
            Severity::Warn,
            format!("Suspicious services detected ({})", susp.len()),
        )
        .with_mitre(mitre(&["T1543.003"]))
        .with_data(&susp)
    });

    if !snapshot.autoruns.is_empty() {
        out.push(
            info(
                "Autorun Entries",
                format!(
                    "Registry autorun entries found ({})",
                    snapshot.autoruns.len()
                ),
            )
            .with_mitre(mitre(&["T1547.001"]))
            .with_data(&snapshot.autoruns),
        );
    }
    out
}

/// Winlogon Shell/Userinit: всё, кроме explorer.exe и стандартного userinit, — ALERT.
pub fn winlogon(snapshot: &SystemSnapshot) -> Vec<Finding> {
    const CAT: &str = "Winlogon";
    let Some(w) = &snapshot.persistence.winlogon else {
        return Vec::new();
    };
    let shell = w.shell.trim();
    let userinit = w.userinit.trim().trim_end_matches(',');
    let default_userinit = format!(r"{}\system32\userinit.exe", snapshot.env.system_root);
    let shell_ok = shell.is_empty() || shell.eq_ignore_ascii_case("explorer.exe");
    let userinit_ok = userinit.is_empty() || userinit.eq_ignore_ascii_case(&default_userinit);
    if shell_ok && userinit_ok {
        vec![info(CAT, "Winlogon Shell/Userinit are default")]
    } else {
        vec![Finding::new(
            CAT,
            Severity::Alert,
            "Winlogon Shell/Userinit modified — persistence via logon process",
        )
        .with_mitre(mitre(&["T1547.004"]))
        .with_data(w)]
    }
}

/// IFEO: серьёзность зависит от ЦЕЛИ перехвата:
/// - инструмент безопасности/анализа → ALERT (саботаж, чем бы ни перехватывали);
/// - посторонний debugger (не taskkill) → ALERT (запуск кода вместо цели);
/// - taskkill на телеметрию → INFO (privacy-твик);
/// - taskkill на что-то ещё → WARN.
pub fn ifeo(snapshot: &SystemSnapshot, rules: &Rules) -> Vec<Finding> {
    const CAT: &str = "IFEO Hijack";
    let ps = &rules.persistence;
    let all: Vec<&IfeoEntry> = snapshot
        .persistence
        .ifeo
        .iter()
        .filter(|e| {
            !ps.ifeo_whitelist
                .iter()
                .any(|w| e.debugger.to_lowercase().contains(w))
        })
        .collect();
    let is_taskkill = |e: &&IfeoEntry| {
        e.debugger
            .to_lowercase()
            .contains(r"\system32\taskkill.exe")
    };
    let (security, rest): (Vec<&IfeoEntry>, Vec<&IfeoEntry>) = all
        .iter()
        .partition(|e| ps.ifeo_security_targets.contains(&e.target.to_lowercase()));
    // Отладчик-программа из Program Files на месте инструмента безопасности —
    // обычно замена диспетчера задач (Process Explorer и т.п.): WARN, не ALERT
    let pf = &snapshot.env.program_files;
    let in_program_files = |e: &&IfeoEntry| {
        let exe = first_token(&e.debugger);
        !is_taskkill(e)
            && (starts_with_ci(&exe, &format!("{pf}\\"))
                || starts_with_ci(&exe, &format!("{pf} (x86)\\")))
    };
    let (replacement, security): (Vec<&IfeoEntry>, Vec<&IfeoEntry>) =
        security.into_iter().partition(in_program_files);
    let (kill, bad_dbg): (Vec<&IfeoEntry>, Vec<&IfeoEntry>) =
        rest.into_iter().partition(is_taskkill);
    let (tweak, kill_odd): (Vec<&IfeoEntry>, Vec<&IfeoEntry>) = kill
        .into_iter()
        .partition(|e| ps.ifeo_telemetry_targets.contains(&e.target.to_lowercase()));

    let mut out = Vec::new();
    if !security.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Alert,
                format!(
                    "IFEO debugger set on SECURITY/ANALYSIS tool(s) ({}) — defense sabotage",
                    security.len()
                ),
            )
            .with_mitre(mitre(&["T1546.012", "T1562.001"]))
            .with_data(&security),
        );
    }
    if !replacement.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "IFEO redirects security/analysis tool(s) to a program in Program Files ({}) — \
                     likely a Task Manager replacement, verify",
                    replacement.len()
                ),
            )
            .with_mitre(mitre(&["T1546.012"]))
            .with_data(&replacement),
        );
    }
    if !bad_dbg.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Alert,
                format!(
                    "IFEO debugger hijack for {} executable(s) — arbitrary code runs instead of target",
                    bad_dbg.len()
                ),
            )
            .with_mitre(mitre(&["T1546.012"]))
            .with_data(&bad_dbg),
        );
    }
    if !kill_odd.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "IFEO taskkill entries for non-telemetry target(s) ({}) — verify",
                    kill_odd.len()
                ),
            )
            .with_mitre(mitre(&["T1546.012"]))
            .with_data(&kill_odd),
        );
    }
    if !tweak.is_empty() {
        out.push(
            info(
                CAT,
                format!(
                    "IFEO taskkill on telemetry binaries ({}) — privacy tweak (O&O ShutUp10 etc.)",
                    tweak.len()
                ),
            )
            .with_mitre(mitre(&["T1546.012"]))
            .with_data(&tweak),
        );
    }
    if all.is_empty() {
        out.push(info(CAT, "No IFEO debugger hijacks found"));
    }
    out
}

/// Папки автозагрузки, профили PowerShell, COM в HKCU.
pub fn startup_profiles_com(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let p = &snapshot.persistence;
    let mut out = Vec::new();

    const RISKY: &[&str] = &[
        ".exe", ".vbs", ".js", ".jse", ".bat", ".cmd", ".ps1", ".hta", ".scr",
    ];
    let risky: Vec<_> = p
        .startup
        .iter()
        .filter(|s| RISKY.contains(&s.extension.as_str()))
        .collect();
    if !risky.is_empty() {
        out.push(
            Finding::new(
                "Startup Folder",
                Severity::Warn,
                format!(
                    "Executable/script directly in Startup folder ({})",
                    risky.len()
                ),
            )
            .with_mitre(mitre(&["T1547.001"]))
            .with_data(&risky),
        );
    }
    out.push(if p.startup.is_empty() {
        info("Startup Folder", "Startup folders are empty")
    } else {
        info(
            "Startup Folder",
            format!("Startup folder items ({})", p.startup.len()),
        )
        .with_mitre(mitre(&["T1547.001"]))
        .with_data(&p.startup)
    });

    if !p.ps_profiles.is_empty() {
        out.push(
            info(
                "PowerShell Profiles",
                format!(
                    "PowerShell profile file(s) exist ({}) — executed on every shell start, review content",
                    p.ps_profiles.len()
                ),
            )
            .with_mitre(mitre(&["T1546.013"]))
            .with_data(&p.ps_profiles),
        );
    }

    let com_temp: Vec<_> = p
        .com
        .iter()
        .filter(|c| {
            let d = c.dll.to_lowercase();
            d.contains(r"\temp\") || d.contains(r"\downloads\")
        })
        .collect();
    if !com_temp.is_empty() {
        out.push(
            Finding::new(
                "COM Hijacking",
                Severity::Warn,
                format!(
                    "Per-user COM object(s) loading DLL from Temp/Downloads ({})",
                    com_temp.len()
                ),
            )
            .with_mitre(mitre(&["T1546.015"]))
            .with_data(&com_temp),
        );
    }
    if !p.com.is_empty() {
        out.push(
            info(
                "COM Hijacking",
                format!(
                    "Per-user COM registrations in HKCU ({}) — normal for Teams/OneDrive etc.",
                    p.com.len()
                ),
            )
            .with_mitre(mitre(&["T1546.015"]))
            .with_data(p.com.iter().take(30).collect::<Vec<_>>()),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Local};
    use smoky_core::snapshot::{ComEntry, EnvPaths, ScheduledTask, StartupItem, WinlogonInfo};

    struct SignedFiles(&'static [&'static str]);

    impl FileInspector for SignedFiles {
        fn signature(&self, path: &str) -> smoky_core::snapshot::SignatureInfo {
            let trusted = self.0.iter().any(|p| p.eq_ignore_ascii_case(path));
            smoky_core::snapshot::SignatureInfo {
                status: if trusted { "Valid" } else { "NotSigned" }.into(),
                signer: String::new(),
                trusted,
            }
        }
        fn sha256(&self, _path: &str) -> Option<String> {
            None
        }
    }

    fn snap() -> SystemSnapshot {
        SystemSnapshot {
            collected_at: Some(Local::now()),
            env: EnvPaths {
                system_root: r"C:\Windows".into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn dns_entry(name: &str, data: &str) -> DnsEntry {
        DnsEntry {
            entry: name.into(),
            name: name.into(),
            data: data.into(),
            ttl: 60,
        }
    }

    #[test]
    fn dns_dga_vs_tld() {
        let mut s = snap();
        s.dns = vec![
            dns_entry("x8f3k2m9q1w7e5r4t6y8u0i2o4p6a8s.com", "1.2.3.4"),
            dns_entry("shop.xyz", "1.2.3.4"),
            dns_entry("shop.xyz", "5.6.7.8"),
            dns_entry("blocked.top", "0.0.0.0"),
            dns_entry("ya.ru", "1.2.3.4"),
            dns_entry(
                "4.5.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.0.c.0.5.6.0.6.2.ip6.arpa.",
                "objects.githubusercontent.com",
            ),
            dns_entry("tracker.club.", "1.2.3.4"),
        ];
        let f = dns(&s, &Rules::builtin());
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("(1 entries)"));
        assert_eq!(f[1].severity, Severity::Info);
        // tracker.club. с завершающей точкой тоже ловится по TLD
        assert!(f[1].message.contains("uncommon TLDs (2)"));
    }

    #[test]
    fn dns_clean() {
        let mut s = snap();
        s.dns = vec![dns_entry("github.com", "140.82.121.4")];
        let f = dns(&s, &Rules::builtin());
        assert_eq!(f[0].message, "No suspicious DNS entries found");
    }

    #[test]
    fn c2_pipes_alert_but_chrome_mojo_ignored() {
        let mut s = snap();
        s.pipes = vec![
            "mojo.1234.5678.123456789".into(),
            "msagent_12".into(),
            "lsass".into(),
        ];
        let f = pipes(&s, &Rules::builtin());
        assert_eq!(f[0].severity, Severity::Alert);
        assert!(f[0].message.contains("(1 pipes)"));
    }

    #[test]
    fn prefetch_recent_lolbins() {
        let mut s = snap();
        let now = s.collected_at.unwrap();
        let pf = |exe: &str, age_h: i64| PrefetchEntry {
            name: format!("{exe}-12345678.pf"),
            exe_name: exe.into(),
            last_write: now - Duration::hours(age_h),
            size_bytes: 1,
        };
        s.prefetch = vec![
            pf("CERTUTIL.EXE", 2),
            pf("CMD.EXE", 1),
            pf("MSHTA.EXE", 48),
            pf("CHROME.EXE", 1),
        ];
        let f = prefetch(&s, &Rules::builtin());
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("(1 items)"));
        assert_eq!(f[1].severity, Severity::Info);
    }

    #[test]
    fn tasks_non_standard_and_windir_expanded() {
        let mut s = snap();
        let t = |name: &str, action: &str| ScheduledTask {
            name: name.into(),
            path: "\\".into(),
            actions: action.into(),
            ..Default::default()
        };
        s.tasks = vec![
            t("Sys", r"%windir%\system32\cleanmgr.exe"),
            t(
                "OneDrive Standalone Update Task",
                r"C:\Users\u\AppData\Local\Microsoft\OneDrive\upd.exe",
            ),
            t("Evil", r#""C:\Users\u\AppData\Roaming\evil.exe""#),
        ];
        s.tasks.push(t(
            "BackgroundDownload",
            r"C:\Program Files (x86)\Microsoft Visual Studio\BackgroundDownload.exe",
        ));
        let files = SignedFiles(&[
            r"C:\Program Files (x86)\Microsoft Visual Studio\BackgroundDownload.exe",
        ]);
        let f = tasks_services_autoruns(&s, &Rules::builtin(), &files);
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("(1)"));
        assert_eq!(f[1].severity, Severity::Info);
        assert!(f[1].message.contains("signed programs (1)"));
    }

    #[test]
    fn winlogon_default_and_modified() {
        let mut s = snap();
        s.persistence.winlogon = Some(WinlogonInfo {
            shell: "explorer.exe".into(),
            userinit: r"C:\Windows\system32\userinit.exe,".into(),
        });
        assert_eq!(winlogon(&s)[0].severity, Severity::Info);
        s.persistence.winlogon.as_mut().unwrap().shell = r"explorer.exe, C:\Temp\x.exe".into();
        assert_eq!(winlogon(&s)[0].severity, Severity::Alert);
    }

    #[test]
    fn ifeo_severity_by_target() {
        let mut s = snap();
        let e = |t: &str, d: &str| IfeoEntry {
            target: t.into(),
            debugger: d.into(),
        };
        s.persistence.ifeo = vec![
            e("taskmgr.exe", r"C:\Windows\System32\taskkill.exe"),
            e("sethc.exe", r"C:\Windows\System32\cmd.exe"),
            e("game.exe", r"C:\Windows\System32\taskkill.exe /f"),
            e("compattelrunner.exe", r"C:\Windows\System32\taskkill.exe"),
            e("app.exe", r"vsjitdebugger.exe"),
            e(
                "procexp.exe",
                r#""C:\Program Files\Argus\launcher.exe" --task-manager"#,
            ),
        ];
        s.env.program_files = r"C:\Program Files".into();
        let f = ifeo(&s, &Rules::builtin());
        let sev: Vec<Severity> = f.iter().map(|f| f.severity).collect();
        assert_eq!(
            sev,
            vec![
                Severity::Alert,
                Severity::Warn,
                Severity::Alert,
                Severity::Warn,
                Severity::Info
            ]
        );
        assert!(f[1].message.contains("Task Manager replacement"));
    }

    #[test]
    fn startup_and_com() {
        let mut s = snap();
        s.persistence.startup = vec![
            StartupItem {
                folder: "f".into(),
                name: "a.lnk".into(),
                extension: ".lnk".into(),
                last_write: None,
            },
            StartupItem {
                folder: "f".into(),
                name: "b.vbs".into(),
                extension: ".vbs".into(),
                last_write: None,
            },
        ];
        s.persistence.com = vec![ComEntry {
            clsid: "{X}".into(),
            dll: r"C:\Users\u\Downloads\x.dll".into(),
        }];
        let f = startup_profiles_com(&s);
        let sev: Vec<Severity> = f.iter().map(|f| f.severity).collect();
        assert_eq!(
            sev,
            vec![
                Severity::Warn,
                Severity::Info,
                Severity::Warn,
                Severity::Info
            ]
        );
    }
}
