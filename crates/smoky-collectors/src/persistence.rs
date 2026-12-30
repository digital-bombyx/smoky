//! Точки закрепления: Run/RunOnce (аналог `Get-IRAutoruns`), службы и
//! расширенный автозапуск (аналог `Get-IRExtendedPersistence`): Winlogon,
//! IFEO, папки автозагрузки, профили PowerShell, COM в HKCU.
//! BITS-задания пока не собираются: им нужен COM (IBackgroundCopyManager).
//!
//! Службы читаются из реестра (`HKLM\SYSTEM\CurrentControlSet\Services`),
//! без WMI: это быстрее и не требует COM. Состояние (Running/Stopped)
//! реестр не хранит — оно появится, когда понадобится анализу.

use chrono::{DateTime, Local};
use smoky_core::snapshot::{
    AutorunEntry, ComEntry, ExtendedPersistence, IfeoEntry, PsProfile, ServiceInfo, StartupItem,
    TypeLibEntry, WinlogonInfo,
};
use std::path::Path;

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};
    use winreg::RegKey;

    /// `HKLM\SOFTWARE\...` → (корень, подключ). HKCU — куст проверяемого
    /// пользователя: при UAC «через плечо» (пароль другого администратора)
    /// процесс с правами работает от чужой учётной записи, и его HKCU — не
    /// тот, где закрепился вредонос.
    pub(crate) fn open(path: &str) -> Option<RegKey> {
        let (hive, sub) = path.split_once('\\')?;
        match hive.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(sub, KEY_READ)
                .ok(),
            "HKCU" | "HKEY_CURRENT_USER" => match crate::system::target_user_sid() {
                Some(sid) => RegKey::predef(HKEY_USERS)
                    .open_subkey_with_flags(format!("{sid}\\{sub}"), KEY_READ)
                    .ok(),
                None => RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey_with_flags(sub, KEY_READ)
                    .ok(),
            },
            _ => None,
        }
    }

    /// Время последнего изменения ключа.
    fn last_write(k: &RegKey) -> Option<DateTime<Local>> {
        let ft = k.query_info().ok()?.last_write_time;
        let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        filetime_to_local(ticks)
    }

    /// Кусты других пользователей, которые сейчас загружены (вошли в
    /// систему или работают их процессы): `HKU\S-1-5-21-…`. Без прав
    /// администратора чужие кусты не открываются — тогда список пуст.
    fn other_user_hives() -> Vec<String> {
        let target = crate::system::target_user_sid();
        RegKey::predef(HKEY_USERS)
            .enum_keys()
            .flatten()
            .filter(|sid| is_user_sid(sid) && Some(sid) != target.as_ref())
            .collect()
    }

    pub fn run_keys(keys: &[String]) -> Vec<AutorunEntry> {
        let mut out = Vec::new();
        let read = |k: &RegKey, label: String, out: &mut Vec<AutorunEntry>| {
            let modified = last_write(k);
            for (name, value) in k.enum_values().flatten() {
                let value = value.to_string();
                let zone = super::launched_file(&value).and_then(|f| smoky_core::motw::read(&f));
                out.push(AutorunEntry {
                    key: label.clone(),
                    name,
                    value,
                    modified,
                    zone,
                });
            }
        };
        let others = other_user_hives();
        for key in keys {
            if let Some(k) = open(key) {
                read(&k, key.clone(), &mut out);
            }
            // HKCU-ключи — ещё и у всех остальных вошедших пользователей
            let Some(sub) = key
                .strip_prefix("HKCU\\")
                .or_else(|| key.strip_prefix("HKEY_CURRENT_USER\\"))
            else {
                continue;
            };
            for sid in &others {
                let Ok(k) = RegKey::predef(HKEY_USERS)
                    .open_subkey_with_flags(format!("{sid}\\{sub}"), KEY_READ)
                else {
                    continue;
                };
                let mut theirs = Vec::new();
                read(&k, format!("HKU\\{sid}\\{sub}"), &mut theirs);
                // Свой куст бывает виден и как HKCU, и как HKU\<SID>
                theirs.retain(|e| {
                    !out.iter().any(|o| {
                        o.key == *key
                            && o.name == e.name
                            && o.value == e.value
                            && o.modified == e.modified
                    })
                });
                out.extend(theirs);
            }
        }
        out
    }

    fn start_mode(start: u32) -> &'static str {
        match start {
            0 => "Boot",
            1 => "System",
            2 => "Auto",
            3 => "Manual",
            4 => "Disabled",
            _ => "Unknown",
        }
    }

    pub fn services() -> Vec<ServiceInfo> {
        let Some(root) = open(r"HKLM\SYSTEM\CurrentControlSet\Services") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for name in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            // Только Win32-службы (Type & 0x30), без драйверов
            let ty: u32 = k.get_value("Type").unwrap_or(0);
            if ty & 0x30 == 0 {
                continue;
            }
            let raw: String = k.get_value("ImagePath").unwrap_or_default();
            // ImagePath — REG_EXPAND_SZ: winreg отдаёт его с нераскрытыми
            // %SystemRoot% и т.п., а Win32_Service в IRScout — раскрытым
            let path_name = expand_env(&raw);
            out.push(ServiceInfo {
                display_name: k.get_value("DisplayName").unwrap_or_default(),
                path_name,
                start_name: k.get_value("ObjectName").unwrap_or_default(),
                start_mode: start_mode(k.get_value("Start").unwrap_or(99)).into(),
                state: String::new(),
                name,
            });
        }
        out
    }

    pub fn winlogon() -> Option<WinlogonInfo> {
        let k = open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")?;
        let user_shell = open(r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
            .and_then(|u| u.get_value::<String, _>("Shell").ok())
            .unwrap_or_default();
        Some(WinlogonInfo {
            shell: k.get_value("Shell").unwrap_or_default(),
            userinit: k.get_value("Userinit").unwrap_or_default(),
            user_shell,
        })
    }

    /// IFEO: `Debugger` (64- и 32-битная ветки) и `SilentProcessExit\
    /// MonitorProcess` — запуск своей программы при завершении цели.
    /// `GlobalFlag` ключа IFEO: DWORD или строка `0x200`.
    fn global_flag(k: &RegKey) -> u32 {
        if let Ok(v) = k.get_value::<u32, _>("GlobalFlag") {
            return v;
        }
        k.get_value::<String, _>("GlobalFlag")
            .ok()
            .and_then(|s| {
                let s = s.trim();
                match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }
            })
            .unwrap_or(0)
    }

    pub fn ifeo() -> Vec<IfeoEntry> {
        let mut out = Vec::new();
        let mut silent_exit_on: Vec<String> = Vec::new();
        for root in [
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        ] {
            let Some(root) = open(root) else { continue };
            for target in root.enum_keys().flatten() {
                let Ok(k) = root.open_subkey_with_flags(&target, KEY_READ) else {
                    continue;
                };
                if let Ok(debugger) = k.get_value::<String, _>("Debugger") {
                    out.push(IfeoEntry {
                        target: target.clone(),
                        debugger,
                        kind: String::new(),
                        active: true,
                    });
                }
                // Application Verifier: GlobalFlag 0x100 + VerifierDlls —
                // DLL грузится в каждый запуск процесса (T1546.012)
                let flags = global_flag(&k);
                if flags & 0x100 != 0 {
                    if let Ok(dlls) = k.get_value::<String, _>("VerifierDlls") {
                        if !dlls.trim().is_empty() {
                            out.push(IfeoEntry {
                                target: target.clone(),
                                debugger: dlls,
                                kind: "VerifierDlls".into(),
                                active: true,
                            });
                        }
                    }
                }
                if flags & 0x200 != 0 {
                    silent_exit_on.push(target.to_lowercase());
                }
            }
        }
        if let Some(spe) =
            open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit")
        {
            for target in spe.enum_keys().flatten() {
                let Ok(k) = spe.open_subkey_with_flags(&target, KEY_READ) else {
                    continue;
                };
                if let Ok(monitor) = k.get_value::<String, _>("MonitorProcess") {
                    if !monitor.trim().is_empty() {
                        let active = silent_exit_on.contains(&target.to_lowercase());
                        out.push(IfeoEntry {
                            target,
                            debugger: monitor,
                            kind: "SilentProcessExit".into(),
                            active,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            (a.target.to_lowercase(), &a.debugger).cmp(&(b.target.to_lowercase(), &b.debugger))
        });
        out.dedup_by(|a, b| a.target.eq_ignore_ascii_case(&b.target) && a.debugger == b.debugger);
        out
    }

    /// Строковые значения ключа HKCU, кроме служебных (`MRUList`).
    fn mru(path: &str) -> Vec<String> {
        let Some(k) = open(path) else {
            return Vec::new();
        };
        let mut out: Vec<(String, String)> = k
            .enum_values()
            .flatten()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("MRUList"))
            .filter_map(|(name, _)| Some((name.clone(), k.get_value::<String, _>(&name).ok()?)))
            .collect();
        out.sort();
        out.into_iter().map(|(_, v)| clean_mru(&v)).collect()
    }

    pub fn run_mru() -> Vec<String> {
        mru(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU")
    }

    pub fn typed_paths() -> Vec<String> {
        mru(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths")
    }

    /// Пути всех библиотек типов в HKCU: `{guid}\{ver}\{lcid}\win32|win64`.
    pub fn typelibs() -> Vec<TypeLibEntry> {
        let Some(root) = open(r"HKCU\Software\Classes\TypeLib") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for guid in root.enum_keys().flatten() {
            let Ok(g) = root.open_subkey_with_flags(&guid, KEY_READ) else {
                continue;
            };
            for ver in g.enum_keys().flatten() {
                let Ok(v) = g.open_subkey_with_flags(&ver, KEY_READ) else {
                    continue;
                };
                for lcid in v.enum_keys().flatten() {
                    for arch in ["win32", "win64"] {
                        if let Ok(path) = v
                            .open_subkey_with_flags(format!(r"{lcid}\{arch}"), KEY_READ)
                            .and_then(|k| k.get_value::<String, _>(""))
                        {
                            if !path.is_empty() {
                                out.push(TypeLibEntry {
                                    guid: guid.clone(),
                                    path,
                                });
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Все CLSID в HKCU с InprocServer32 или LocalServer32 (без
    /// ограничения количества: перехват мог оказаться и за 500-м ключом).
    pub fn com() -> Vec<ComEntry> {
        let Some(root) = open(r"HKCU\Software\Classes\CLSID") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for clsid in root.enum_keys().flatten() {
            for server in ["InprocServer32", "LocalServer32"] {
                let Ok(k) = root.open_subkey_with_flags(format!(r"{clsid}\{server}"), KEY_READ)
                else {
                    continue;
                };
                if let Ok(dll) = k.get_value::<String, _>("") {
                    if !dll.is_empty() {
                        out.push(ComEntry {
                            clsid: clsid.clone(),
                            dll,
                        });
                    }
                }
            }
        }
        out
    }
}

#[cfg(windows)]
pub(crate) use imp::open as open_key;

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn run_keys(_keys: &[String]) -> Vec<AutorunEntry> {
        Vec::new()
    }
    pub fn services() -> Vec<ServiceInfo> {
        Vec::new()
    }
    pub fn winlogon() -> Option<WinlogonInfo> {
        None
    }
    pub fn ifeo() -> Vec<IfeoEntry> {
        Vec::new()
    }
    pub fn com() -> Vec<ComEntry> {
        Vec::new()
    }
    pub fn run_mru() -> Vec<String> {
        Vec::new()
    }
    pub fn typed_paths() -> Vec<String> {
        Vec::new()
    }
    pub fn typelibs() -> Vec<TypeLibEntry> {
        Vec::new()
    }
}

/// Раскрыть `%VAR%`: системные папки — от самой Windows, остальное — из
/// окружения процесса (`system::env_var`); неизвестные переменные остаются
/// как есть. Префикс `\SystemRoot\` (так пишут пути драйверов) тоже раскрывается.
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match crate::system::env_var(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    if out.is_char_boundary(12)
        && out.len() >= 12
        && out[..12].eq_ignore_ascii_case(r"\SystemRoot\")
    {
        let root = crate::system::env_var("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        out = format!(r"{root}\{}", &out[12..]);
    }
    out
}

/// SID обычной учётной записи (`S-1-5-21-…-RID`), без `_Classes`.
pub fn is_user_sid(s: &str) -> bool {
    s.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .split('-')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// FILETIME (сотни наносекунд с 1601 года) → местное время.
pub fn filetime_to_local(ticks: u64) -> Option<DateTime<Local>> {
    const EPOCH_DIFF: i64 = 11_644_473_600;
    if ticks == 0 {
        return None;
    }
    let secs = i64::try_from(ticks / 10_000_000).ok()? - EPOCH_DIFF;
    let nanos = (ticks % 10_000_000) as u32 * 100;
    chrono::DateTime::from_timestamp(secs, nanos).map(|t| t.with_timezone(&Local))
}

/// Записи из ключей Run/RunOnce (список ключей — из правил).
pub fn run_keys(keys: &[String]) -> Vec<AutorunEntry> {
    imp::run_keys(keys)
}

/// Win32-службы из реестра.
pub fn services() -> Vec<ServiceInfo> {
    imp::services()
}

fn modified(meta: &std::fs::Metadata) -> Option<DateTime<Local>> {
    meta.modified().ok().map(DateTime::<Local>::from)
}

/// Переменная окружения проверяемого пользователя: APPDATA и USERPROFILE
/// при UAC «через плечо» берутся из его профиля, а не из профиля
/// администратора, от которого работает процесс.
pub(crate) fn env(name: &str) -> Option<String> {
    if let Some(profile) = crate::system::target_user_profile() {
        match name {
            "USERPROFILE" => return Some(profile),
            "APPDATA" => return Some(format!(r"{profile}\AppData\Roaming")),
            "LOCALAPPDATA" => return Some(format!(r"{profile}\AppData\Local")),
            _ => {}
        }
    }
    crate::system::env_var(name)
}

/// Читаемые строки ярлыка (ASCII и UTF-16): цель и аргументы без разбора
/// формата `.lnk`.
pub fn link_strings(bytes: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    let printable = |c: u16| (0x20..0x7f).contains(&c) || (0x400..0x500).contains(&c);
    // UTF-16LE
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let mut cur = Vec::new();
    for &u in &units {
        if printable(u) {
            cur.push(u);
        } else {
            if cur.len() >= 6 {
                out.push(String::from_utf16_lossy(&cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= 6 {
        out.push(String::from_utf16_lossy(&cur));
    }
    // ASCII
    let mut cur = String::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 6 {
                out.push(std::mem::take(&mut cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= 6 {
        out.push(cur);
    }
    out.dedup();
    let mut s = out.join(" | ");
    if s.len() > 2048 {
        let mut end = 2048;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Программы, которые запускают переданный им файл: полезная нагрузка —
/// первый аргумент, а не сама программа.
const HOSTS: &[&str] = &[
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

/// Файл, который на самом деле запускает команда: исполняемый файл или,
/// для `rundll32`/`wscript`/…, первый аргумент-путь. С раскрытыми
/// переменными окружения; `None` — пути нет (URL, пустая строка).
pub fn launched_file(cmd: &str) -> Option<String> {
    let cmd = expand_env(cmd.trim());
    let exe = smoky_analysis::winpath::exe_of_cmdline(&cmd);
    let base = exe
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let host = HOSTS
        .iter()
        .any(|h| base == *h || format!("{base}.exe") == *h);
    let file = if host {
        let rest = cmd.trim_start_matches('"');
        let rest = rest.get(exe.len()..).unwrap_or_default();
        let mut rest = rest.trim_start_matches('"').trim_start();
        // Первый аргумент, не похожий на ключ (`//B`, `/s`, `-e`)
        let mut arg = "";
        while !rest.is_empty() {
            let (tok, tail) = if let Some(q) = rest.strip_prefix('"') {
                q.split_once('"').unwrap_or((q, ""))
            } else {
                rest.split_once(char::is_whitespace).unwrap_or((rest, ""))
            };
            rest = tail.trim_start();
            if !tok.starts_with('/') && !tok.starts_with('-') && !tok.is_empty() {
                arg = tok;
                break;
            }
        }
        // rundll32 a.dll,Entry
        let arg = arg.split(',').next().unwrap_or_default();
        if arg.is_empty() {
            exe
        } else {
            arg.to_string()
        }
    } else {
        exe
    };
    let is_path = file.get(1..3) == Some(":\\") || file.starts_with("\\\\");
    is_path.then_some(file)
}

/// Файлы в папках автозагрузки пользователя и всех пользователей.
pub fn startup_items() -> Vec<StartupItem> {
    let mut dirs = Vec::new();
    if let Some(appdata) = env("APPDATA") {
        dirs.push(format!(
            r"{appdata}\Microsoft\Windows\Start Menu\Programs\Startup"
        ));
    }
    if let Some(pd) = env("ProgramData") {
        dirs.push(format!(
            r"{pd}\Microsoft\Windows\Start Menu\Programs\Startup"
        ));
    }
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if !meta.is_file() || name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let extension = Path::new(&name)
                .extension()
                .map(|x| format!(".{}", x.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            let path = e.path().to_string_lossy().into_owned();
            let (link_strings, link) = if extension == ".lnk" && meta.len() < 1024 * 1024 {
                match std::fs::read(&path) {
                    Ok(b) => match smoky_core::lnk::parse(&b) {
                        // Для эвристик — команда, которую выполнит ярлык,
                        // и рабочая папка
                        Some(l) => (format!("{} | {}", l.command_line(), l.working_dir), Some(l)),
                        None => (link_strings(&b), None),
                    },
                    Err(_) => (String::new(), None),
                }
            } else {
                (String::new(), None)
            };
            let target_zone = link
                .as_ref()
                .and_then(|l| launched_file(&l.command_line()))
                .and_then(|f| smoky_core::motw::read(&f));
            out.push(StartupItem {
                folder: dir.clone(),
                name,
                extension,
                last_write: modified(&meta),
                link_strings,
                link,
                zone: smoky_core::motw::read(&path),
                target_zone,
            });
        }
    }
    out
}

/// Профили PowerShell 7 и Windows PowerShell — выполняются при каждом старте шелла.
pub fn ps_profiles() -> Vec<PsProfile> {
    let mut paths = Vec::new();
    let mut homes = Vec::new();
    if let Some(sr) = env("SystemRoot") {
        homes.push(format!(r"{sr}\System32\WindowsPowerShell\v1.0"));
    }
    if let Some(pf) = env("ProgramFiles") {
        homes.push(format!(r"{pf}\PowerShell\7"));
    }
    for home in homes {
        paths.push(format!(r"{home}\profile.ps1"));
        paths.push(format!(r"{home}\Microsoft.PowerShell_profile.ps1"));
    }
    if let Some(profile) = env("USERPROFILE") {
        for sub in ["PowerShell", "WindowsPowerShell"] {
            paths.push(format!(r"{profile}\Documents\{sub}\profile.ps1"));
            paths.push(format!(
                r"{profile}\Documents\{sub}\Microsoft.PowerShell_profile.ps1"
            ));
        }
    }
    paths.dedup();
    paths
        .into_iter()
        .filter_map(|path| {
            let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file())?;
            Some(PsProfile {
                size_bytes: meta.len(),
                last_write: modified(&meta),
                path,
            })
        })
        .collect()
}

/// Все расширенные точки закрепления.
pub fn extended() -> ExtendedPersistence {
    ExtendedPersistence {
        winlogon: imp::winlogon(),
        ifeo: imp::ifeo(),
        startup: startup_items(),
        ps_profiles: ps_profiles(),
        com: imp::com(),
        run_mru: imp::run_mru(),
        typed_paths: imp::typed_paths(),
        // Собирает `ps_history`: ему нужно сообщить, что файл не прочитан
        ps_history: Vec::new(),
        typelibs: imp::typelibs(),
        points: crate::autostart::collect(),
    }
}

/// Значение RunMRU кончается на `\1` (номер способа запуска).
pub fn clean_mru(v: &str) -> String {
    v.strip_suffix("\\1").unwrap_or(v).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_sids_and_filetime() {
        assert!(is_user_sid("S-1-5-21-111-222-333-1001"));
        assert!(!is_user_sid("S-1-5-21-111-222-333-1001_Classes"));
        assert!(!is_user_sid("S-1-5-18"));
        assert!(!is_user_sid(".DEFAULT"));
        // 2020-01-01T00:00:00Z
        let t = filetime_to_local(132_223_104_000_000_000).unwrap();
        assert_eq!(t.timestamp(), 1_577_836_800);
        assert!(filetime_to_local(0).is_none());
    }

    #[test]
    fn launched_files() {
        assert_eq!(
            launched_file(r#""C:\Program Files\App\app.exe" --tray"#).as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(
            launched_file(r"C:\Windows\System32\rundll32.exe C:\Users\u\x.dll,Start").as_deref(),
            Some(r"C:\Users\u\x.dll")
        );
        assert_eq!(
            launched_file(r#"wscript.exe //B "C:\Users\u\a b.vbs""#).as_deref(),
            Some(r"C:\Users\u\a b.vbs")
        );
        assert_eq!(
            launched_file(r"wscript.exe C:\Users\u\a.vbs").as_deref(),
            Some(r"C:\Users\u\a.vbs")
        );
        assert_eq!(
            launched_file(r"mshta.exe vbscript:Close(Execute(1))").as_deref(),
            None
        );
        assert_eq!(launched_file("").as_deref(), None);
        assert_eq!(
            launched_file(r"\\srv\share\a.exe").as_deref(),
            Some(r"\\srv\share\a.exe")
        );
    }

    #[test]
    fn expands_env_vars() {
        std::env::set_var("SMOKY_TEST_ROOT", r"C:\Windows");
        assert_eq!(
            expand_env(r"%SMOKY_TEST_ROOT%\system32\svchost.exe -k netsvcs"),
            r"C:\Windows\system32\svchost.exe -k netsvcs"
        );
        assert_eq!(
            expand_env("%NO_SUCH_VAR_SMOKY%\\x"),
            "%NO_SUCH_VAR_SMOKY%\\x"
        );
        assert_eq!(expand_env("100% sure"), "100% sure");
    }
}
