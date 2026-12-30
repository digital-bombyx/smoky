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

/// Модуль процесса: путь, адрес, размер.
pub type ModuleRange = (String, u64, u64);

/// Процесс, открытый для чтения памяти.
#[cfg(windows)]
pub struct ProcessMemory {
    handle: windows::Win32::Foundation::HANDLE,
    /// Загруженные модули; первый — сама программа.
    pub modules: Vec<ModuleRange>,
}

#[cfg(windows)]
impl ProcessMemory {
    /// `None` — нет прав, процесс защищён или уже закрылся.
    pub fn open(pid: u32) -> Option<Self> {
        use windows::Win32::Foundation::HMODULE;
        use windows::Win32::System::ProcessStatus::{
            EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL,
            MODULEINFO,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };
        // SAFETY: обычный вызов WinAPI; дескриптор закрывает Drop.
        let handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }.ok()?;
        let mut p = Self {
            handle,
            modules: Vec::new(),
        };
        let mut mods = vec![HMODULE::default(); 2048];
        let mut needed = 0u32;
        // SAFETY: размер буфера передан, буфер живёт до конца вызова.
        unsafe {
            EnumProcessModulesEx(
                handle,
                mods.as_mut_ptr(),
                std::mem::size_of_val(mods.as_slice()) as u32,
                &mut needed,
                LIST_MODULES_ALL,
            )
        }
        .ok()?;
        mods.truncate(needed as usize / std::mem::size_of::<HMODULE>());
        for m in mods {
            let mut buf = [0u16; 1024];
            let mut info = MODULEINFO::default();
            // SAFETY: handle открыт, буферы нужного размера.
            let (len, known) = unsafe {
                (
                    GetModuleFileNameExW(Some(handle), Some(m), &mut buf) as usize,
                    GetModuleInformation(
                        handle,
                        m,
                        &mut info,
                        std::mem::size_of::<MODULEINFO>() as u32,
                    )
                    .is_ok(),
                )
            };
            let path = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
            let path = path.strip_prefix(r"\\?\").unwrap_or(&path).to_string();
            let size = if known { info.SizeOfImage } else { 0 };
            p.modules.push((path, m.0 as u64, u64::from(size)));
        }
        (!p.modules.is_empty()).then_some(p)
    }

    /// До `len` байт по адресу; пусто — адрес недоступен.
    pub fn read(&self, addr: u64, len: usize) -> Vec<u8> {
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        let mut buf = vec![0u8; len];
        let mut read = 0usize;
        // SAFETY: читаем чужую память в свой буфер длиной len.
        let _ = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const _,
                buf.as_mut_ptr().cast(),
                len,
                Some(&mut read),
            )
        };
        buf.truncate(read);
        buf
    }

    /// Память по адресу — отображение файла программы.
    pub fn is_image(&self, addr: u64) -> Option<bool> {
        use windows::Win32::System::Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE,
        };
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: размер структуры передан верно.
        let n = unsafe {
            VirtualQueryEx(
                self.handle,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        (n != 0 && mbi.State == MEM_COMMIT).then_some(mbi.Type == MEM_IMAGE)
    }
}

#[cfg(windows)]
impl Drop for ProcessMemory {
    fn drop(&mut self) {
        // SAFETY: дескриптор получен от OpenProcess и закрывается один раз.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(not(windows))]
pub struct ProcessMemory {
    pub modules: Vec<ModuleRange>,
}

#[cfg(not(windows))]
impl ProcessMemory {
    pub fn open(_pid: u32) -> Option<Self> {
        None
    }
    pub fn read(&self, _addr: u64, _len: usize) -> Vec<u8> {
        Vec::new()
    }
    pub fn is_image(&self, _addr: u64) -> Option<bool> {
        None
    }
}
