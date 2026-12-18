//! Сведения о машине, пути окружения, права администратора.

use smoky_core::finding::SystemInfo;
use smoky_core::snapshot::EnvPaths;
use std::env;

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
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
    let system_root = var("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let program_files = var("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let mut temp_roots: Vec<String> = Vec::new();
    for v in ["TEMP", "TMP", "PUBLIC"] {
        if let Some(p) = var(v) {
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
