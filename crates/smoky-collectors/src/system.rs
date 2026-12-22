//! Сведения о машине, пути окружения, права администратора.

use smoky_core::finding::SystemInfo;
use smoky_core::snapshot::EnvPaths;
use std::env;

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

/// Папка Windows по её идентификатору — от самой системы, а не из
/// окружения процесса.
#[cfg(windows)]
fn known_folder(id: &windows::core::GUID) -> Option<String> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    // SAFETY: строку выделяет система, освобождаем её после копирования.
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let path = p.to_string().ok();
        CoTaskMemFree(Some(p.0 as *const _));
        path.filter(|v| !v.is_empty())
    }
}

/// Переменные окружения, которые указывают на системные папки. Окружение
/// процессу передаёт тот, кто его запустил, и значения оттуда могут быть
/// чужими, поэтому берём пути у Windows.
#[cfg(windows)]
static SYSTEM_FOLDERS: std::sync::LazyLock<Vec<(&str, String)>> = std::sync::LazyLock::new(|| {
    use windows::Win32::UI::Shell as sh;
    let mut out = Vec::new();
    for (id, names) in [
        (&sh::FOLDERID_Windows, &["SystemRoot", "windir"][..]),
        (&sh::FOLDERID_ProgramFiles, &["ProgramFiles"]),
        (&sh::FOLDERID_ProgramFilesX64, &["ProgramW6432"]),
        (&sh::FOLDERID_ProgramFilesX86, &["ProgramFiles(x86)"]),
        (&sh::FOLDERID_ProgramFilesCommon, &["CommonProgramFiles"]),
        (
            &sh::FOLDERID_ProgramData,
            &["ProgramData", "ALLUSERSPROFILE"],
        ),
        (&sh::FOLDERID_Public, &["PUBLIC"]),
    ] {
        if let Some(path) = known_folder(id) {
            if names[0] == "SystemRoot" {
                if let Some(drive) = path.get(..2) {
                    out.push(("SystemDrive", drive.to_string()));
                }
            }
            out.extend(names.iter().map(|n| (*n, path.clone())));
        }
    }
    out
});

/// Значение переменной окружения: для системных папок (`SystemRoot`,
/// `ProgramFiles`, `ProgramData` …) — путь от самой Windows, для остальных —
/// из окружения процесса.
pub fn env_var(name: &str) -> Option<String> {
    #[cfg(windows)]
    if let Some((_, path)) = SYSTEM_FOLDERS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        return Some(path.clone());
    }
    var(name)
}

/// SID проверяемого пользователя (`SMOKY_USER_SID`): окно без прав
/// передаёт его исполнителю с правами, чтобы тот читал HKCU и профиль
/// того, кто работает за компьютером, а не администратора из UAC.
pub fn target_user_sid() -> Option<String> {
    var("SMOKY_USER_SID").filter(|s| {
        s.starts_with("S-1-")
            && s.bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    })
}

/// Профиль проверяемого пользователя (`SMOKY_USER_PROFILE`).
pub fn target_user_profile() -> Option<String> {
    var("SMOKY_USER_PROFILE").filter(|p| std::path::Path::new(p).is_absolute())
}

/// Временные и общедоступные каталоги — запуск оттуда подозрителен.
pub fn env_paths() -> EnvPaths {
    let system_root = env_var("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let program_files = env_var("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let mut temp_roots: Vec<String> = Vec::new();
    for v in ["TEMP", "TMP", "PUBLIC"] {
        if let Some(p) = env_var(v) {
            temp_roots.push(p);
        }
    }
    temp_roots.push(format!(r"{system_root}\Temp"));
    if let Some(profile) = target_user_profile() {
        temp_roots.push(format!(r"{profile}\AppData\Local\Temp"));
        temp_roots.push(format!(r"{profile}\AppData\Roaming"));
    }
    if let Some(profile) = var("USERPROFILE") {
        temp_roots.push(format!(r"{profile}\AppData\Local\Temp"));
        temp_roots.push(format!(r"{profile}\AppData\Roaming"));
    }
    temp_roots.sort();
    temp_roots.dedup();
    EnvPaths {
        system_root,
        program_files,
        temp_roots,
    }
}

/// Запущен ли процесс с правами администратора.
#[cfg(windows)]
pub fn is_admin() -> bool {
    // SAFETY: функция без аргументов, только читает токен текущего процесса.
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

#[cfg(not(windows))]
pub fn is_admin() -> bool {
    false
}

/// Включить привилегию отладки (SeDebugPrivilege) в токене процесса. У
/// администратора она есть, но выключена, и без неё `OpenProcess` не
/// открывает службы и процессы других сеансов: проверка памяти и список
/// DLL видят только свои программы. Процессы с защитой PPL (Defender,
/// LSASS) недоступны и с ней. `true` — включена.
#[cfg(windows)]
pub fn enable_debug_privilege() -> bool {
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: токен своего процесса, handle закрывается ниже.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .is_err()
    {
        return false;
    }
    let mut luid = LUID::default();
    // SAFETY: SE_DEBUG_NAME — статическая строка, luid и tp живут до конца
    // вызовов.
    let ok = unsafe { LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut luid) }.is_ok() && {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // AdjustTokenPrivileges успешен и без нужной привилегии в токене:
        // это видно только по ERROR_NOT_ALL_ASSIGNED
        unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }.is_ok()
            && unsafe { GetLastError() } != ERROR_NOT_ALL_ASSIGNED
    };
    // SAFETY: handle из OpenProcessToken.
    let _ = unsafe { CloseHandle(token) };
    ok
}

#[cfg(not(windows))]
pub fn enable_debug_privilege() -> bool {
    false
}

pub fn system_info() -> SystemInfo {
    SystemInfo {
        computer_name: sysinfo::System::host_name()
            .or_else(|| var("COMPUTERNAME"))
            .unwrap_or_default(),
        os: sysinfo::System::long_os_version().unwrap_or_default(),
        domain: var("USERDOMAIN").unwrap_or_default(),
        current_user: var("USERNAME").or_else(|| var("USER")).unwrap_or_default(),
        uptime_secs: sysinfo::System::uptime(),
        is_admin: is_admin(),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn system_folders_ignore_the_environment() {
        // Подменённая переменная не должна уводить от настоящих папок
        std::env::set_var("ProgramW6432", r"D:\elsewhere");
        let pf = env_var("ProgramW6432").unwrap();
        assert_ne!(pf, r"D:\elsewhere");
        assert!(std::path::Path::new(&pf).is_dir(), "{pf}");
        let root = env_var("systemroot").unwrap();
        assert!(std::path::Path::new(&root).join("System32").is_dir());
        assert_eq!(env_paths().system_root, root);
        // Остальное — по-прежнему из окружения
        std::env::set_var("SMOKY_ENV_TEST", "x");
        assert_eq!(env_var("SMOKY_ENV_TEST").as_deref(), Some("x"));
        assert_eq!(env_var("NO_SUCH_VAR_SMOKY"), None);
    }
}
