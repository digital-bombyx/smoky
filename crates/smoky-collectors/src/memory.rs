//! Чтение частной исполняемой памяти процесса (для YARA по памяти).

/// Вызвать `f(адрес, защита, данные)` для каждого участка частной
/// исполняемой памяти процесса (`MEM_PRIVATE`, `PAGE_EXECUTE_READ*`).
/// Участок длиннее `max_region` читается с начала. `f` вернул `false` —
/// остановиться. Ошибка — процесс не открылся (нет прав, защищённый).
#[cfg(windows)]
pub fn for_each_exec_region(
    pid: u32,
    max_region: usize,
    f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
) -> Result<(), String> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
        PAGE_NOACCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
        .map_err(|e| e.to_string())?;
    let mut addr: usize = 0;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let n = unsafe {
            VirtualQueryEx(
                h,
                Some(addr as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if n == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        let prot = mbi.Protect;
        let readable_exec = [
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ]
        .iter()
        .find(|p| prot.0 & 0xff == p.0);
        // Частная исполняемая память — внедрённый код. Из образов и
        // отображений — только RWX: у штатных DLL секция кода RX, а
        // записываемый исполняемый участок образа бывает после правки
        // кода в памяти (module stomping, патчи). Все RX-образы читать
        // нельзя — это гигабайты системных DLL.
        let kind_ok = mbi.Type == MEM_PRIVATE
            || ((mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED)
                && prot.0 & 0xff == PAGE_EXECUTE_READWRITE.0);
        if mbi.State == MEM_COMMIT && kind_ok && (prot.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0 {
            if let Some(p) = readable_exec {
                let len = size.min(max_region);
                buf.resize(len, 0);
                let mut read = 0usize;
                let _ = unsafe {
                    ReadProcessMemory(
                        h,
                        base as *const c_void,
                        buf.as_mut_ptr().cast(),
                        len,
                        Some(&mut read),
                    )
                };
                if read > 0 {
                    let name = if *p == PAGE_EXECUTE_READ {
                        "RX"
                    } else if *p == PAGE_EXECUTE_READWRITE {
                        "RWX"
                    } else {
                        "RWC"
                    };
                    if !f(base as u64, name, &buf[..read]) {
                        break;
                    }
                }
            }
        }
        match base.checked_add(size) {
            Some(next) if next > addr => addr = next,
            _ => break,
        }
    }
    unsafe {
        let _ = CloseHandle(h);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn for_each_exec_region(
    _pid: u32,
    _max_region: usize,
    _f: &mut dyn FnMut(u64, &str, &[u8]) -> bool,
) -> Result<(), String> {
    Err("только в Windows".into())
}
