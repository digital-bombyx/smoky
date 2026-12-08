//! Расширения браузеров (T1176): установленные в обход магазина и с
//! широким доступом, неподписанные в Firefox, навязанные политикой со
//! стороннего адреса.
//!
//! Магазинные расширения не тревожат, даже со множеством прав: это
//! обычные блокировщики рекламы и менеджеры паролей. Тревожит
//! сочетание: расширение не из магазина + опасные права.

use serde::Serialize;
use smoky_core::snapshot::{BrowserExtension, ExtensionPolicy, SystemSnapshot};
use smoky_core::{Finding, Severity};

const CAT: &str = "Browser Extensions";
const MITRE: &str = "T1176.001";

/// Права, которые сами по себе дают перехват трафика или управление
/// браузером.
const POWERFUL: &[&str] = &["debugger", "nativeMessaging", "proxy", "management"];

/// Права, опасные вместе с доступом ко всем сайтам: кража cookies,
/// внедрение скриптов, перехват запросов.
const WITH_ALL_SITES: &[&str] = &[
    "cookies",
    "scripting",
    "webRequest",
    "webRequestBlocking",
    "declarativeNetRequestWithHostAccess",
    "clipboardRead",
    "history",
    "tabCapture",
    "desktopCapture",
];

/// Доступ ко всем сайтам.
pub fn all_sites(e: &BrowserExtension) -> bool {
    e.hosts.iter().any(|h| {
        let h = h.trim();
        h == "<all_urls>"
            || h == "*://*/*"
            || h == "http://*/*"
            || h == "https://*/*"
            || h == "*://*/"
            || h.starts_with("file:///")
    })
}

/// Почему права расширения опасны; пусто — не опасны.
pub fn risky_permissions(e: &BrowserExtension) -> Vec<String> {
    let has = |p: &str| e.permissions.iter().any(|x| x == p);
    let mut out: Vec<String> = POWERFUL
        .iter()
        .filter(|p| has(p))
        .map(|p| p.to_string())
        .collect();
    if all_sites(e) {
        let with: Vec<&str> = WITH_ALL_SITES.iter().copied().filter(|p| has(p)).collect();
        if !with.is_empty() {
            out.push(format!("all sites + {}", with.join(", ")));
        }
    }
    out
}

#[derive(Serialize)]
struct Hit<'a> {
    #[serde(flatten)]
    ext: &'a BrowserExtension,
    reasons: Vec<String>,
}

pub fn extensions(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let b = &snapshot.browser_extensions;
    let mut warn: Vec<Hit> = Vec::new();
    let mut info: Vec<Hit> = Vec::new();
    for e in &b.extensions {
        let risky = risky_permissions(e);
        let mut reasons = Vec::new();
        if e.signed == Some(false) {
            reasons.push("Not signed by Mozilla".to_string());
        }
        let off_store = match e.source.as_str() {
            "unpacked" => Some("Loaded unpacked (developer mode)"),
            "sideloaded" => Some("Installed outside the store (no store update URL)"),
            "external" => Some("Installed by another program"),
            _ => None,
        };
        if let Some(why) = off_store {
            reasons.push(why.to_string());
        }
        reasons.extend(risky.iter().map(|r| format!("Permissions: {r}")));
        let alarming =
            e.enabled && (e.signed == Some(false) || (off_store.is_some() && !risky.is_empty()));
        if alarming {
            warn.push(Hit { ext: e, reasons });
        } else if off_store.is_some() || !risky.is_empty() {
            info.push(Hit { ext: e, reasons });
        }
    }

    // Принудительная установка со стороннего адреса: так ставят свои
    // расширения и вредоносы (ChromeLoader и т.п.), и пользователь не
    // может их удалить
    let (store_policies, foreign_policies): (Vec<&ExtensionPolicy>, Vec<&ExtensionPolicy>) =
        b.policies.iter().partition(|p| policy_from_store(p));

    let mut out = Vec::new();
    if !foreign_policies.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Browser extensions force-installed by policy from a non-store address ({})",
                    foreign_policies.len()
                ),
            )
            .with_mitre(vec![MITRE.into(), "T1484.001".into()])
            .with_data(&foreign_policies),
        );
    }
    if !warn.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Warn,
                format!(
                    "Browser extensions from outside the store with dangerous permissions ({})",
                    warn.len()
                ),
            )
            .with_mitre(vec![MITRE.into()])
            .with_data(&warn),
        );
    }
    if !info.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!(
                    "Browser extensions to review: outside the store or with broad access ({})",
                    info.len()
                ),
            )
            .with_mitre(vec![MITRE.into()])
            .with_data(&info),
        );
    }
    if !store_policies.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!(
                    "Browser extensions force-installed by policy from the store ({}) — usually set by an administrator",
                    store_policies.len()
                ),
            )
            .with_data(&store_policies),
        );
    }
    if !b.extensions.is_empty() {
        out.push(
            Finding::new(
                CAT,
                Severity::Info,
                format!("Browser extensions installed ({})", b.extensions.len()),
            )
            .with_data(&b.extensions),
        );
    }
    out
}

fn policy_from_store(p: &ExtensionPolicy) -> bool {
    let u = p.url.trim().to_ascii_lowercase();
    // Без адреса Chromium берёт расширение из своего магазина
    (u.is_empty() && !p.id.is_empty())
        || u.starts_with("https://clients2.google.com/service/update2/crx")
        || u.starts_with("https://edge.microsoft.com/extensionwebstorebase/")
        || u.starts_with("https://addons.mozilla.org/")
}

/// Процессы самих браузеров и их встроенных компонентов: им файлы
/// профиля открывать можно.
const BROWSER_PROCESSES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "vivaldi.exe",
    "browser.exe",
    "firefox.exe",
    "msedgewebview2.exe",
    "plugin-container.exe",
];

#[derive(Serialize)]
struct Holder<'a> {
    browser: &'a str,
    file: &'a str,
    pid: u32,
    process: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<&'a str>,
}

/// Посторонний процесс держит открытыми пароли или cookies браузера:
/// так работают инфостилеры (T1555.003, T1539). Снимок разовый: стилер,
/// который уже отработал, так не поймать.
pub fn credential_access(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let mut hits = Vec::new();
    for h in &snapshot.browser_file_holders {
        if h.pid == snapshot.self_pid {
            continue;
        }
        let proc_ = snapshot.processes.iter().find(|p| p.pid == h.pid);
        let name = proc_
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| h.app.clone());
        let lower = name.to_lowercase();
        if BROWSER_PROCESSES.iter().any(|b| lower == *b) {
            continue;
        }
        // Restart Manager даёт «Google Chrome» вместо имени файла
        if proc_.is_none() && lower.contains(&h.browser.to_lowercase()) {
            continue;
        }
        hits.push(Holder {
            browser: &h.browser,
            file: &h.file,
            pid: h.pid,
            process: name,
            exe: proc_.and_then(|p| p.exe.as_deref()),
        });
    }
    if hits.is_empty() {
        return Vec::new();
    }
    let mut who: Vec<&str> = hits.iter().map(|h| h.process.as_str()).collect();
    who.sort_unstable();
    who.dedup();
    vec![Finding::new(
        "Browser Credentials",
        Severity::Warn,
        format!(
            "A non-browser process has the browser's password or cookie files open: {} — infostealers read them; backup and sync tools may too",
            who.join(", ")
        ),
    )
    .with_mitre(vec!["T1555.003".into(), "T1539".into()])
    .with_data(&hits)]
}

#[cfg(test)]
mod tests {
    #[test]
    fn foreign_process_holding_browser_files() {
        use smoky_core::snapshot::{BrowserFileHolder, ProcessInfo, SystemSnapshot};
        let mut s = SystemSnapshot {
            self_pid: 1,
            ..Default::default()
        };
        let p = |pid, name: &str| ProcessInfo {
            pid,
            name: name.into(),
            exe: Some(format!(r"C:\x\{name}")),
            ..Default::default()
        };
        s.processes = vec![p(10, "chrome.exe"), p(11, "upd.exe")];
        let h = |pid, app: &str| BrowserFileHolder {
            browser: "Chrome".into(),
            file: r"C:\Users\a\...\Login Data".into(),
            pid,
            app: app.into(),
        };
        s.browser_file_holders = vec![h(10, ""), h(1, "smoky"), h(99, "Google Chrome")];
        assert!(super::credential_access(&s).is_empty());
        s.browser_file_holders.push(h(11, ""));
        let f = super::credential_access(&s);
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("upd.exe"));
        assert_eq!(f[0].severity, smoky_core::Severity::Warn);
    }

    use super::*;
    use smoky_core::snapshot::BrowserExtensions;

    fn ext(id: &str, source: &str, perms: &[&str], hosts: &[&str]) -> BrowserExtension {
        BrowserExtension {
            browser: "Chrome".into(),
            id: id.into(),
            name: id.into(),
            source: source.into(),
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            enabled: true,
            ..Default::default()
        }
    }

    fn run(exts: Vec<BrowserExtension>, policies: Vec<ExtensionPolicy>) -> Vec<Finding> {
        let s = SystemSnapshot {
            browser_extensions: BrowserExtensions {
                extensions: exts,
                policies,
            },
            ..Default::default()
        };
        extensions(&s)
    }

    #[test]
    fn store_extension_with_broad_access_is_info() {
        let f = run(
            vec![ext(
                "ublock",
                "store",
                &["webRequest", "storage"],
                &["<all_urls>"],
            )],
            vec![],
        );
        assert!(f.iter().all(|f| f.severity == Severity::Info));
        assert!(f[0].message.contains("to review"));
    }

    #[test]
    fn unpacked_cookie_stealer_is_warn() {
        let f = run(
            vec![
                ext(
                    "dev",
                    "unpacked",
                    &["cookies", "scripting"],
                    &["<all_urls>"],
                ),
                ext(
                    "harmless",
                    "unpacked",
                    &["storage"],
                    &["https://example.com/*"],
                ),
            ],
            vec![],
        );
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("(1)"));
        assert!(f[0].mitre.contains(&MITRE.to_string()));
        // Безобидное распакованное — только в списке на просмотр
        assert_eq!(f[1].severity, Severity::Info);
    }

    #[test]
    fn disabled_extension_is_not_warn() {
        let mut e = ext("dev", "sideloaded", &["debugger"], &[]);
        e.enabled = false;
        let f = run(vec![e], vec![]);
        assert!(f.iter().all(|f| f.severity == Severity::Info));
    }

    #[test]
    fn unsigned_firefox_is_warn() {
        let mut e = ext("evil@x", "store", &[], &[]);
        e.browser = "Firefox".into();
        e.signed = Some(false);
        let f = run(vec![e], vec![]);
        assert_eq!(f[0].severity, Severity::Warn);
    }

    #[test]
    fn policies() {
        let p = |id: &str, url: &str| ExtensionPolicy {
            browser: "Chrome".into(),
            key: r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist".into(),
            id: id.into(),
            url: url.into(),
        };
        let f = run(
            vec![],
            vec![
                p("aaaa", "https://clients2.google.com/service/update2/crx"),
                p("bbbb", ""),
                p("cccc", "http://evil.test/update.xml"),
            ],
        );
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("non-store address (1)"));
        assert_eq!(f[1].severity, Severity::Info);
        assert!(f[1].message.contains("from the store (2)"));
    }

    #[test]
    fn nothing_installed_nothing_reported() {
        assert!(run(vec![], vec![]).is_empty());
    }
}
