//! Расширения браузеров: Chromium-семейство (Chrome, Edge, Brave,
//! Vivaldi, Яндекс) и Firefox, во всех профилях всех пользователей, плюс
//! принудительная установка через групповые политики.
//!
//! Только чтение файлов профиля (`Preferences`, `Secure Preferences`,
//! `manifest.json`, `extensions.json`) — без запуска браузера. Разбор не
//! зависит от Windows и тестируется на любой ОС; политики читаются из
//! реестра только на Windows.

use serde_json::Value;
use smoky_core::snapshot::{BrowserExtension, BrowserExtensions, ExtensionPolicy};
use std::path::{Path, PathBuf};

/// Chromium-браузеры: имя и путь `User Data` относительно профиля Windows.
const CHROMIUM: &[(&str, &str)] = &[
    ("Chrome", r"AppData\Local\Google\Chrome\User Data"),
    ("Edge", r"AppData\Local\Microsoft\Edge\User Data"),
    (
        "Brave",
        r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
    ),
    ("Vivaldi", r"AppData\Local\Vivaldi\User Data"),
    ("Yandex", r"AppData\Local\Yandex\YandexBrowser\User Data"),
];

const FIREFOX_PROFILES: &str = r"AppData\Roaming\Mozilla\Firefox\Profiles";

/// Адреса обновления официальных магазинов расширений.
pub const STORE_UPDATE_URLS: &[&str] = &[
    "https://clients2.google.com/service/update2/crx",
    "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
    "https://extensions.update.microsoft.com/",
    "https://addons.opera.com/",
];

/// Адрес — магазин расширений.
pub fn is_store_url(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    STORE_UPDATE_URLS.iter().any(|s| u.starts_with(s))
}

/// Системные профили, в которых не бывает браузеров пользователя.
const SKIP_USERS: &[&str] = &["public", "default", "default user", "all users"];

/// Собрать расширения всех пользователей и политики.
pub fn collect() -> BrowserExtensions {
    let mut extensions = Vec::new();
    if let Some(root) = users_root() {
        extensions = collect_in(&root);
    }
    BrowserExtensions {
        extensions,
        policies: policies(),
    }
}

/// Каталог профилей Windows (`C:\Users`).
fn users_root() -> Option<PathBuf> {
    let profile = crate::system::target_user_profile()
        .or_else(|| std::env::var("USERPROFILE").ok())
        .filter(|p| !p.is_empty())?;
    Path::new(&profile).parent().map(Path::to_path_buf)
}

/// Расширения в профилях пользователей под `users_root`.
pub fn collect_in(users_root: &Path) -> Vec<BrowserExtension> {
    let mut out = Vec::new();
    let Ok(users) = std::fs::read_dir(users_root) else {
        return out;
    };
    let mut users: Vec<PathBuf> = users.flatten().map(|e| e.path()).collect();
    users.sort();
    for home in users.into_iter().filter(|p| p.is_dir()) {
        let user = file_name(&home);
        if SKIP_USERS.contains(&user.to_lowercase().as_str()) {
            continue;
        }
        for (browser, rel) in CHROMIUM {
            let data = join_win(&home, rel);
            for profile in chromium_profiles(&data) {
                out.extend(chromium_profile(browser, &user, &profile));
            }
        }
        let ff = join_win(&home, FIREFOX_PROFILES);
        if let Ok(profiles) = std::fs::read_dir(&ff) {
            let mut profiles: Vec<PathBuf> = profiles.flatten().map(|e| e.path()).collect();
            profiles.sort();
            for profile in profiles {
                out.extend(firefox_profile(&user, &profile));
            }
        }
    }
    out
}

/// Файлы браузеров с паролями, ключами и cookies: `(браузер, путь)`.
pub fn credential_files_in(users_root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(users) = std::fs::read_dir(users_root) else {
        return out;
    };
    let mut users: Vec<PathBuf> = users.flatten().map(|e| e.path()).collect();
    users.sort();
    let mut push = |browser: &str, p: PathBuf| {
        if p.is_file() {
            out.push((browser.to_string(), p));
        }
    };
    for home in users.into_iter().filter(|p| p.is_dir()) {
        if SKIP_USERS.contains(&file_name(&home).to_lowercase().as_str()) {
            continue;
        }
        for (browser, rel) in CHROMIUM {
            let data = join_win(&home, rel);
            push(browser, data.join("Local State"));
            for profile in chromium_profiles(&data) {
                for f in ["Login Data", "Web Data", "Cookies", r"Network\Cookies"] {
                    push(browser, join_win(&profile, f));
                }
            }
        }
        if let Ok(profiles) = std::fs::read_dir(join_win(&home, FIREFOX_PROFILES)) {
            let mut profiles: Vec<PathBuf> = profiles.flatten().map(|e| e.path()).collect();
            profiles.sort();
            for profile in profiles {
                for f in ["logins.json", "key4.db", "cookies.sqlite"] {
                    push("Firefox", profile.join(f));
                }
            }
        }
    }
    out
}

/// Какие процессы держат открытыми файлы паролей и cookies браузеров
/// (Restart Manager: без прав администратора видны процессы своего
/// пользователя). Идея — Vigil, реализация своя.
pub fn credential_holders() -> Vec<smoky_core::snapshot::BrowserFileHolder> {
    let Some(root) = users_root() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (browser, path) in credential_files_in(&root) {
        let file = path.display().to_string();
        for (pid, app) in holders(&file) {
            out.push(smoky_core::snapshot::BrowserFileHolder {
                browser: browser.clone(),
                file: file.clone(),
                pid,
                app,
            });
        }
    }
    out
}

#[cfg(windows)]
fn holders(file: &str) -> Vec<(u32, String)> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    if unsafe { RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) } != ERROR_SUCCESS {
        return Vec::new();
    }
    let wide: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    let files = [PCWSTR(wide.as_ptr())];
    let mut out = Vec::new();
    if unsafe { RmRegisterResources(session, Some(&files), None, None) } == ERROR_SUCCESS {
        let mut infos = vec![RM_PROCESS_INFO::default(); 16];
        for _ in 0..3 {
            let mut needed = 0u32;
            let mut count = infos.len() as u32;
            let mut reasons = 0u32;
            let r = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    Some(infos.as_mut_ptr()),
                    &mut reasons,
                )
            };
            if r == ERROR_MORE_DATA {
                infos.resize(needed as usize + 4, RM_PROCESS_INFO::default());
                continue;
            }
            if r == ERROR_SUCCESS {
                for i in &infos[..count as usize] {
                    let name = &i.strAppName;
                    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                    out.push((
                        i.Process.dwProcessId,
                        String::from_utf16_lossy(&name[..len]),
                    ));
                }
            }
            break;
        }
    }
    unsafe {
        let _ = RmEndSession(session);
    }
    out
}

#[cfg(not(windows))]
fn holders(_file: &str) -> Vec<(u32, String)> {
    Vec::new()
}

/// Путь с обратными слешами: на Windows — как есть, в тестах на Linux —
/// по компонентам.
fn join_win(base: &Path, rel: &str) -> PathBuf {
    rel.split('\\').fold(base.to_path_buf(), |p, c| p.join(c))
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_json(p: &Path) -> Option<Value> {
    // Файлы профиля бывают большими, но не гигантскими: ограничим 32 МБ
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() > 32 * 1024 * 1024 {
        return None;
    }
    let text = std::fs::read(p).ok()?;
    // manifest.json иногда начинается с BOM
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text);
    serde_json::from_slice(text).ok()
}

/// Профили Chromium: `Default`, `Profile N` и прочие папки с `Preferences`.
fn chromium_profiles(user_data: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(user_data) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("Preferences").is_file() || p.join("Extensions").is_dir())
        .filter(|p| {
            let n = file_name(p).to_lowercase();
            n != "system profile" && n != "guest profile"
        })
        .collect();
    v.sort();
    v
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Права и сайты из manifest.json.
fn manifest_access(m: &Value) -> (Vec<String>, Vec<String>) {
    let mut perms = Vec::new();
    let mut hosts = Vec::new();
    // В MV2 сайты лежат вперемешку с правами
    for p in strings(m.get("permissions")) {
        if p.contains("://") || p == "<all_urls>" {
            hosts.push(p);
        } else {
            perms.push(p);
        }
    }
    hosts.extend(strings(m.get("host_permissions")));
    if let Some(cs) = m.get("content_scripts").and_then(Value::as_array) {
        for c in cs {
            hosts.extend(strings(c.get("matches")));
        }
    }
    perms.sort();
    perms.dedup();
    hosts.sort();
    hosts.dedup();
    (perms, hosts)
}

/// Имя `__MSG_key__` — из `_locales/<default_locale>/messages.json`.
fn manifest_name(m: &Value, dir: &Path) -> String {
    let raw = m.get("name").and_then(Value::as_str).unwrap_or_default();
    let Some(key) = raw
        .strip_prefix("__MSG_")
        .and_then(|k| k.strip_suffix("__"))
    else {
        return raw.to_string();
    };
    let locale = m
        .get("default_locale")
        .and_then(Value::as_str)
        .unwrap_or("en");
    let msgs = read_json(&dir.join("_locales").join(locale).join("messages.json"));
    msgs.as_ref()
        .and_then(Value::as_object)
        .and_then(|o| {
            o.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .and_then(|(_, v)| v.get("message"))
                .and_then(Value::as_str)
        })
        .map(str::to_string)
        .unwrap_or_else(|| raw.to_string())
}

/// Последняя версия расширения в `Extensions\<id>\<версия>`.
fn latest_version_dir(ext_dir: &Path) -> Option<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(ext_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("manifest.json").is_file())
        .collect();
    v.sort_by_key(|p| version_key(&file_name(p)));
    v.pop()
}

fn version_key(s: &str) -> Vec<u64> {
    s.split(['.', '_'])
        .map(|x| x.parse().unwrap_or(0))
        .collect()
}

/// Расширения одного профиля Chromium.
pub fn chromium_profile(browser: &str, user: &str, profile: &Path) -> Vec<BrowserExtension> {
    // Настройки расширений: в Secure Preferences (защищены HMAC) и в
    // Preferences; объединяем, Secure — приоритетнее
    let mut settings = serde_json::Map::new();
    for f in ["Preferences", "Secure Preferences"] {
        if let Some(Value::Object(o)) =
            read_json(&profile.join(f)).and_then(|v| v.pointer("/extensions/settings").cloned())
        {
            settings.extend(o);
        }
    }
    let ext_root = profile.join("Extensions");
    let mut ids: Vec<String> = settings.keys().cloned().collect();
    if let Ok(entries) = std::fs::read_dir(&ext_root) {
        ids.extend(entries.flatten().map(|e| file_name(&e.path())));
    }
    ids.sort();
    ids.dedup();

    let mut out = Vec::new();
    for id in ids {
        if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
            continue;
        }
        let s = settings.get(&id);
        let location = s
            .and_then(|s| s.get("location"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        // 5 — компонент браузера, 10 — внешний компонент: часть браузера
        if location == 5 || location == 10 {
            continue;
        }
        let unpacked = location == 4 || location == 8;
        let dir = if unpacked {
            s.and_then(|s| s.get("path"))
                .and_then(Value::as_str)
                .map(PathBuf::from)
        } else {
            latest_version_dir(&ext_root.join(&id))
        };
        let manifest = dir
            .as_ref()
            .and_then(|d| read_json(&d.join("manifest.json")))
            .or_else(|| s.and_then(|s| s.get("manifest")).cloned());
        let Some(m) = manifest else { continue };
        // Темы и приложения без доступа к страницам не интересны
        if m.get("theme").is_some() {
            continue;
        }
        let (permissions, hosts) = manifest_access(&m);
        let update_url = m
            .get("update_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let from_webstore = s
            .and_then(|s| s.get("from_webstore"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let source = match location {
            4 | 8 => "unpacked",
            7 | 9 => "policy",
            _ if is_store_url(&update_url) || from_webstore => "store",
            2 | 3 | 6 => "external",
            _ => "sideloaded",
        };
        let state = s.and_then(|s| s.get("state")).and_then(Value::as_i64);
        let disabled = match s.and_then(|s| s.get("disable_reasons")) {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(Value::Array(a)) => !a.is_empty(),
            _ => false,
        };
        out.push(BrowserExtension {
            browser: browser.into(),
            user: user.into(),
            profile: file_name(profile),
            id: id.clone(),
            name: dir
                .as_deref()
                .map(|d| manifest_name(&m, d))
                .unwrap_or_else(|| {
                    m.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                }),
            version: m
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            source: source.into(),
            path: dir.map(|d| d.display().to_string()).unwrap_or_default(),
            update_url,
            permissions,
            hosts,
            enabled: state != Some(0) && !disabled,
            signed: None,
        });
    }
    out
}

/// Расширения одного профиля Firefox (`extensions.json`).
pub fn firefox_profile(user: &str, profile: &Path) -> Vec<BrowserExtension> {
    let Some(v) = read_json(&profile.join("extensions.json")) else {
        return Vec::new();
    };
    let Some(addons) = v.get("addons").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in addons {
        let str_of = |k: &str| {
            a.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        if str_of("type") != "extension" {
            continue;
        }
        let location = str_of("location");
        // Встроенные в Firefox
        if location.starts_with("app-builtin") || location == "app-system-defaults" {
            continue;
        }
        let signed_state = a.get("signedState").and_then(Value::as_i64);
        let source = match location.as_str() {
            "temporary-install" => "unpacked",
            "app-profile" => "store",
            "app-system-policy" => "policy",
            _ => "external",
        };
        let perms = a.get("userPermissions");
        let mut permissions = strings(perms.and_then(|p| p.get("permissions")));
        let mut hosts = strings(perms.and_then(|p| p.get("origins")));
        permissions.sort();
        hosts.sort();
        out.push(BrowserExtension {
            browser: "Firefox".into(),
            user: user.into(),
            profile: file_name(profile),
            id: str_of("id"),
            name: a
                .pointer("/defaultLocale/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            version: str_of("version"),
            source: source.into(),
            path: str_of("path"),
            update_url: str_of("sourceURI"),
            permissions,
            hosts,
            enabled: a.get("active").and_then(Value::as_bool).unwrap_or(false),
            // 2 — подписано, 3 и 4 — системные и привилегированные;
            // 0 — подписи нет, отрицательные — подпись сломана
            signed: signed_state.map(|s| s >= 1),
        });
    }
    out
}

#[cfg(windows)]
fn policies() -> Vec<ExtensionPolicy> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};
    use winreg::RegKey;
    let chromium = [
        ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
        ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
        ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
        ("Yandex", r"SOFTWARE\Policies\YandexBrowser"),
    ];
    let mut roots: Vec<(String, RegKey)> =
        vec![("HKLM".into(), RegKey::predef(HKEY_LOCAL_MACHINE))];
    match crate::system::target_user_sid() {
        Some(sid) => {
            if let Ok(k) = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&sid, KEY_READ) {
                roots.push(("HKCU".into(), k));
            }
        }
        None => roots.push(("HKCU".into(), RegKey::predef(HKEY_CURRENT_USER))),
    }
    let mut out = Vec::new();
    for (hive, root) in &roots {
        for (browser, base) in chromium {
            let path = format!(r"{base}\ExtensionInstallForcelist");
            let Ok(k) = root.open_subkey_with_flags(&path, KEY_READ) else {
                continue;
            };
            for (_, value) in k.enum_values().flatten() {
                let v = value.to_string();
                let (id, url) = v.split_once(';').unwrap_or((v.as_str(), ""));
                out.push(ExtensionPolicy {
                    browser: browser.into(),
                    key: format!(r"{hive}\{path}"),
                    id: id.trim().into(),
                    url: url.trim().into(),
                });
            }
        }
        let path = r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install";
        if let Ok(k) = root.open_subkey_with_flags(path, KEY_READ) {
            for (_, value) in k.enum_values().flatten() {
                out.push(ExtensionPolicy {
                    browser: "Firefox".into(),
                    key: format!(r"{hive}\{path}"),
                    id: String::new(),
                    url: value.to_string().trim().into(),
                });
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn policies() -> Vec<ExtensionPolicy> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Папка теста, которая удаляется вместе со значением.
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("smoky-br-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    const STORE_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DEV_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SIDE_ID: &str = "cccccccccccccccccccccccccccccccc";
    const COMP_ID: &str = "dddddddddddddddddddddddddddddddd";

    fn chrome_profile(root: &Path) -> PathBuf {
        let prof = join_win(root, r"alice\AppData\Local\Google\Chrome\User Data\Default");
        // Магазин: две версии, берём новую; имя через _locales
        let store = prof.join("Extensions").join(STORE_ID);
        write(
            &store.join("1.2.0_0").join("manifest.json"),
            r#"{"name":"Old","version":"1.2.0"}"#,
        );
        write(
            &store.join("1.10.0_0").join("manifest.json"),
            "\u{FEFF}{\"name\":\"__MSG_appName__\",\"default_locale\":\"en\",\"version\":\"1.10.0\",\
             \"update_url\":\"https://clients2.google.com/service/update2/crx\",\
             \"permissions\":[\"storage\",\"tabs\"]}",
        );
        write(
            &store.join("1.10.0_0").join("_locales/en/messages.json"),
            r#"{"APPNAME":{"message":"Good Store Ext"}}"#,
        );
        // Распакованное (режим разработчика), лежит где угодно
        let dev = root.join("dev-ext");
        write(
            &dev.join("manifest.json"),
            r#"{"name":"Dev","version":"0.1","manifest_version":3,
                "permissions":["cookies","scripting"],"host_permissions":["<all_urls>"]}"#,
        );
        // Без адреса магазина
        write(
            &prof
                .join("Extensions")
                .join(SIDE_ID)
                .join("2.0_0")
                .join("manifest.json"),
            r#"{"name":"Side","version":"2.0","permissions":["webRequest","http://*/*"],
                "content_scripts":[{"matches":["https://*/*"],"js":["a.js"]}]}"#,
        );
        let prefs = format!(
            r#"{{"extensions":{{"settings":{{
                "{STORE_ID}":{{"location":1,"from_webstore":true,"state":1}},
                "{DEV_ID}":{{"location":4,"path":{dev:?}}},
                "{SIDE_ID}":{{"location":1,"disable_reasons":[1]}},
                "{COMP_ID}":{{"location":5,"manifest":{{"name":"Component","version":"1"}}}},
                "not-an-id":{{"location":1}}
            }}}}}}"#,
            dev = dev.display().to_string()
        );
        write(&prof.join("Secure Preferences"), &prefs);
        write(&prof.join("Preferences"), "{}");
        prof
    }

    #[test]
    fn chromium_extensions_are_classified() {
        let guard = tmp("chromium");
        let root = guard.0.clone();
        chrome_profile(&root);
        let all = collect_in(&root);
        assert_eq!(all.len(), 3, "{all:#?}");
        let by = |id: &str| all.iter().find(|e| e.id == id).unwrap();

        let s = by(STORE_ID);
        assert_eq!(s.browser, "Chrome");
        assert_eq!(s.user, "alice");
        assert_eq!(s.profile, "Default");
        assert_eq!(s.name, "Good Store Ext");
        assert_eq!(s.version, "1.10.0");
        assert_eq!(s.source, "store");
        assert!(s.enabled);
        assert_eq!(s.permissions, ["storage", "tabs"]);

        let d = by(DEV_ID);
        assert_eq!(d.source, "unpacked");
        assert_eq!(d.hosts, ["<all_urls>"]);
        assert_eq!(d.permissions, ["cookies", "scripting"]);

        let x = by(SIDE_ID);
        assert_eq!(x.source, "sideloaded");
        assert!(!x.enabled);
        assert_eq!(x.permissions, ["webRequest"]);
        assert_eq!(x.hosts, ["http://*/*", "https://*/*"]);
    }

    #[test]
    fn firefox_extensions() {
        let guard = tmp("firefox");
        let root = guard.0.clone();
        let prof = join_win(
            &root,
            r"bob\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default",
        );
        write(
            &prof.join("extensions.json"),
            r#"{"addons":[
                {"id":"ublock@x","type":"extension","location":"app-profile","active":true,
                 "signedState":2,"version":"1.0","defaultLocale":{"name":"uBlock"},
                 "userPermissions":{"permissions":["storage"],"origins":["<all_urls>"]}},
                {"id":"evil@x","type":"extension","location":"app-profile","active":true,
                 "signedState":0,"version":"0.1","defaultLocale":{"name":"Evil"}},
                {"id":"builtin@mozilla.org","type":"extension","location":"app-builtin","active":true},
                {"id":"dict@x","type":"dictionary","location":"app-profile","active":true}
            ]}"#,
        );
        let all = collect_in(&root);
        assert_eq!(all.len(), 2, "{all:#?}");
        assert_eq!(all[0].name, "uBlock");
        assert_eq!(all[0].signed, Some(true));
        assert_eq!(all[0].hosts, ["<all_urls>"]);
        assert_eq!(all[1].signed, Some(false));
        assert_eq!(all[1].browser, "Firefox");
        assert_eq!(all[1].profile, "abc.default");
    }

    #[test]
    fn credential_files() {
        let guard = tmp("creds");
        let root = guard.0.clone();
        let prof = chrome_profile(&root);
        write(&prof.join("Login Data"), "x");
        write(&join_win(&prof, r"Network\Cookies"), "x");
        write(
            &join_win(
                &root,
                r"alice\AppData\Local\Google\Chrome\User Data\Local State",
            ),
            "{}",
        );
        let ff = join_win(
            &root,
            r"bob\AppData\Roaming\Mozilla\Firefox\Profiles\x.default",
        );
        write(&ff.join("logins.json"), "{}");
        write(&ff.join("key4.db"), "x");
        let files = credential_files_in(&root);
        let names: Vec<String> = files
            .iter()
            .map(|(b, p)| format!("{b}:{}", file_name(p)))
            .collect();
        assert_eq!(
            names,
            [
                "Chrome:Local State",
                "Chrome:Login Data",
                "Chrome:Cookies",
                "Firefox:logins.json",
                "Firefox:key4.db"
            ]
        );
    }

    #[test]
    fn system_profiles_and_garbage_are_ignored() {
        let guard = tmp("skip");
        let root = guard.0.clone();
        write(
            &join_win(
                &root,
                r"Public\AppData\Local\Google\Chrome\User Data\Default\Preferences",
            ),
            "{}",
        );
        write(
            &join_win(
                &root,
                r"eve\AppData\Local\Google\Chrome\User Data\Default\Preferences",
            ),
            "not json",
        );
        assert!(collect_in(&root).is_empty());
    }

    #[test]
    fn store_urls() {
        assert!(is_store_url(
            "https://clients2.google.com/service/update2/crx"
        ));
        assert!(is_store_url(
            "https://edge.microsoft.com/extensionwebstorebase/v1/crx?x"
        ));
        assert!(!is_store_url("http://evil.test/update.xml"));
        assert!(!is_store_url(""));
    }
}
