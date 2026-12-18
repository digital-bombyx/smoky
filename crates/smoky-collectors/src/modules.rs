//! DLL, загруженные в процессы: для поиска подмены DLL (DLL sideloading,
//! T1574.002), когда доверенная программа грузит чужую библиотеку из
//! папки пользователя. Идея — Glassbox Antivirus Scanner, реализация своя.

use smoky_core::snapshot::{EnvPaths, LoadedModule, ProcessInfo};

/// Оставить ли DLL в снимке: всё, кроме Windows (но не `Windows\Temp`) и
/// Program Files. Там тысячи библиотек, и без прав администратора их не
/// подменить.
pub fn keep(path: &str, env: &EnvPaths) -> bool {
    let p = path.to_lowercase();
    let under = |dir: &str| {
        let d = dir.trim_end_matches('\\').to_lowercase();
        !d.is_empty() && p.starts_with(&format!("{d}\\"))
    };
    let windows = under(&env.system_root)
        && !under(&format!(r"{}\Temp", env.system_root.trim_end_matches('\\')));
    !(windows
        || under(&env.program_files)
        || under(&format!(
            "{} (x86)",
            env.program_files.trim_end_matches('\\')
        )))
}

/// DLL всех процессов, которые удалось открыть (без прав администратора —
/// только свои). Основной exe процесса не входит.
#[cfg(windows)]
pub fn collect(processes: &[ProcessInfo], self_pid: u32, env: &EnvPaths) -> Vec<LoadedModule> {
    use windows::Win32::Foundation::{CloseHandle, HMODULE};
    use windows::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };
    let mut out = Vec::new();
    for p in processes.iter().filter(|p| p.pid > 4 && p.pid != self_pid) {
        // SAFETY: обычный вызов WinAPI; дескриптор закрывается ниже.
        let Ok(h) =
            (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, p.pid) })
        else {
            continue;
        };
        let mut mods = vec![HMODULE::default(); 512];
        for _ in 0..2 {
            let mut needed = 0u32;
            let size = (mods.len() * std::mem::size_of::<HMODULE>()) as u32;
            // SAFETY: буфер mods размером size байт живёт до конца вызова.
            let ok = unsafe {
                EnumProcessModulesEx(h, mods.as_mut_ptr(), size, &mut needed, LIST_MODULES_ALL)
            }
            .is_ok();
            let n = needed as usize / std::mem::size_of::<HMODULE>();
            if !ok {
                mods.clear();
                break;
            }
            if n <= mods.len() {
                mods.truncate(n);
                break;
            }
            // Модулей больше, чем места: ещё одна попытка с запасом
            mods = vec![HMODULE::default(); n + 64];
        }
        // Первый модуль — сам exe
        for &m in mods.iter().skip(1) {
            let mut buf = [0u16; 1024];
            // SAFETY: h открыт, buf — обычный буфер.
            let len = unsafe { GetModuleFileNameExW(Some(h), Some(m), &mut buf) } as usize;
            if len == 0 {
                continue;
            }
            let path = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
            let path = path.strip_prefix(r"\\?\").unwrap_or(&path).to_string();
            if keep(&path, env) {
                out.push(LoadedModule { pid: p.pid, path });
            }
        }
        // SAFETY: дескриптор получен от OpenProcess выше.
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    out
}

#[cfg(not(windows))]
pub fn collect(_: &[ProcessInfo], _: u32, _: &EnvPaths) -> Vec<LoadedModule> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_program_files_are_dropped() {
        let env = EnvPaths {
            system_root: r"C:\Windows".into(),
            program_files: r"C:\Program Files".into(),
            temp_roots: vec![],
        };
        assert!(!keep(r"C:\Windows\System32\ntdll.dll", &env));
        assert!(!keep(r"c:\windows\winsxs\x\comctl32.dll", &env));
        assert!(!keep(r"C:\Program Files\App\a.dll", &env));
        assert!(!keep(r"C:\Program Files (x86)\App\a.dll", &env));
        assert!(keep(r"C:\Users\u\AppData\Local\Temp\x.dll", &env));
        assert!(keep(r"C:\ProgramData\x.dll", &env));
        assert!(keep(r"C:\Windows2\x.dll", &env));
        assert!(keep(r"C:\Windows\Temp\x.dll", &env));
    }
}
