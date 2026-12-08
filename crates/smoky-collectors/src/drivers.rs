//! Загруженные драйверы ядра: имя, путь и SHA-256 — для сверки со
//! списком уязвимых и вредоносных драйверов LOLDrivers (BYOVD, T1068).
//! Разовый снимок, без наблюдения. Идея — InsiEDR, реализация своя.

use smoky_core::snapshot::DriverInfo;

/// Путь из `GetDeviceDriverFileNameW` → обычный путь Windows.
/// `\SystemRoot\…`, `\??\C:\…`, `\Windows\…`, `System32\…`.
pub fn normalize_path(raw: &str, system_root: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let root = system_root.trim_end_matches('\\');
    if lower.starts_with(r"\systemroot\") {
        return format!(r"{root}\{}", &raw[r"\SystemRoot\".len()..]);
    }
    if let Some(p) = raw.strip_prefix(r"\??\") {
        return p.to_string();
    }
    if lower.starts_with(r"\windows\") {
        let drive = root.get(..2).unwrap_or("C:");
        return format!("{drive}{raw}");
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!(r"{root}\{raw}");
    }
    raw.to_string()
}

#[cfg(windows)]
pub fn collect(system_root: &str) -> Vec<DriverInfo> {
    use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
    let mut bases = vec![std::ptr::null_mut(); 1024];
    let mut needed = 0u32;
    let size = (bases.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32;
    if unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), size, &mut needed) }.is_err() {
        return Vec::new();
    }
    let count = (needed as usize / std::mem::size_of::<*mut core::ffi::c_void>()).min(bases.len());
    let mut out: Vec<DriverInfo> = Vec::new();
    for &base in &bases[..count] {
        let mut buf = [0u16; 1024];
        let n = unsafe { GetDeviceDriverFileNameW(base, &mut buf) } as usize;
        if n == 0 {
            continue;
        }
        let raw = String::from_utf16_lossy(&buf[..n]);
        let path = normalize_path(&raw, system_root);
        if out.iter().any(|d| d.path.eq_ignore_ascii_case(&path)) {
            continue;
        }
        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
        let sha256 = crate::files::sha256_file(&path).unwrap_or_default();
        out.push(DriverInfo { name, path, sha256 });
    }
    out
}

#[cfg(not(windows))]
pub fn collect(_system_root: &str) -> Vec<DriverInfo> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_kernel_paths() {
        let r = r"C:\Windows";
        assert_eq!(
            normalize_path(r"\SystemRoot\System32\drivers\ACPI.sys", r),
            r"C:\Windows\System32\drivers\ACPI.sys"
        );
        assert_eq!(
            normalize_path(r"\??\D:\tools\RTCore64.sys", r),
            r"D:\tools\RTCore64.sys"
        );
        assert_eq!(
            normalize_path(r"\Windows\System32\ntoskrnl.exe", r),
            r"C:\Windows\System32\ntoskrnl.exe"
        );
        assert_eq!(
            normalize_path(r"System32\DRIVERS\x.sys", r),
            r"C:\Windows\System32\DRIVERS\x.sys"
        );
    }
}
