//! Файлы процесса с правами администратора.
//!
//! Триаж, выгрузка журналов и проверка по расписанию работают с правами, а
//! отчёты и настройки лежат в папках пользователя, где любая его программа
//! может подменить каталог ссылкой. Здесь — то, что не даёт такой подмене
//! увести запись или удаление в чужое место:
//!
//! - [`NewFile`] — новый файл, который пишется, переименовывается и
//!   удаляется только через свой хэндл, с проверкой настоящего пути;
//! - [`admin_dir`] — временный каталог, куда пишет только администратор;
//! - системные папки — от самой Windows, а не из переменных окружения,
//!   которые пользователь может переопределить.
//!
//! Чтение не ограничивается: программы, поставленные через ссылки (папка
//! `current` у scoop), и перенесённые профили должны проверяться как обычно.

use std::path::{Path, PathBuf};

/// Каталог, который удаляется вместе со значением.
#[derive(Debug)]
pub struct TempDir(pub PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Настоящий путь каталога, без ссылок. На томе, где Windows его не
/// сообщает (диски в памяти), — путь как есть.
pub fn real_dir(dir: &Path) -> PathBuf {
    std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

/// Записать файл атомарно, не уходя по подменённым каталогам.
pub fn write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    let dir = real_dir(dir.unwrap_or_else(|| Path::new(".")));
    write_real(&dir.join(name), data)
}

/// [`write`] для пути, каталог которого уже настоящий ([`real_dir`]). Стал
/// с тех пор ссылкой — ошибка.
pub fn write_real(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let f = NewFile::create_real(path)?;
    f.file().write_all(data)?;
    f.commit()
}

/// Новый файл рядом с `target` под случайным именем. [`NewFile::commit`]
/// ставит его на место `target`; без этого он удаляется.
///
/// Пока файл открыт, ни один каталог на пути к нему нельзя ни
/// переименовать, ни сделать ссылкой, а сам файл — удалить.
#[derive(Debug)]
pub struct NewFile {
    file: std::fs::File,
    target: PathBuf,
    #[cfg(not(windows))]
    tmp: PathBuf,
    committed: bool,
}

impl NewFile {
    /// Каталог `target` может быть ссылкой: она раскрывается один раз.
    pub fn create(target: &Path) -> std::io::Result<Self> {
        let dir = target.parent().filter(|p| !p.as_os_str().is_empty());
        let name = target
            .file_name()
            .ok_or_else(|| std::io::Error::other("no file name"))?;
        Self::create_real(&real_dir(dir.unwrap_or_else(|| Path::new("."))).join(name))
    }

    fn create_real(target: &Path) -> std::io::Result<Self> {
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = target.with_file_name(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
        let me = Self {
            file: sys::create(&tmp)?,
            target: target.to_path_buf(),
            #[cfg(not(windows))]
            tmp: tmp.clone(),
            committed: false,
        };
        // Файл создан не там, где просили: каталог успели подменить. Drop
        // удалит его через хэндл
        if !sys::is_at(&me.file, &tmp) {
            return Err(std::io::Error::other(format!(
                "{}: the folder was replaced with a link",
                target.display()
            )));
        }
        Ok(me)
    }

    pub fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// Сбросить на диск и поставить на место `target`, заменив прежний файл.
    pub fn commit(mut self) -> std::io::Result<()> {
        self.file.sync_all()?;
        #[cfg(windows)]
        sys::rename(&self.file, &self.target)?;
        #[cfg(not(windows))]
        std::fs::rename(&self.tmp, &self.target)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.committed {
            #[cfg(windows)]
            sys::delete(&self.file);
            #[cfg(not(windows))]
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Права на каталог [`admin_dir`]: полный доступ у системы и
/// администраторов, чтение — у `reader`. Владелец — администраторы, а
/// владельцу отдельных файлов внутри права на смену доступа не даются.
/// `None` — `reader` не похож на SID.
fn admin_sddl(reader: Option<&str>) -> Option<String> {
    let mut s = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)".to_owned();
    if let Some(sid) = reader {
        let digits = sid.strip_prefix("S-1-")?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
            return None;
        }
        s.push_str(&format!("(A;OICI;FRFX;;;{sid})"));
    }
    Some(s)
}

/// Новый каталог в `Windows\Temp`, куда пишут только администраторы; читать
/// может ещё пользователь `reader` (SID). Нужны права администратора.
pub fn admin_dir(reader: Option<&str>) -> std::io::Result<TempDir> {
    let sddl = admin_sddl(reader).ok_or_else(|| std::io::Error::other("bad SID"))?;
    let dir = scratch_dir().join(format!("smoky-{}", uuid::Uuid::new_v4().simple()));
    sys::create_dir(&dir, &sddl)?;
    Ok(TempDir(dir))
}

/// Куда класть временные файлы: с правами администратора — `Windows\Temp`
/// (чужой файл там не подменить), иначе — временный каталог пользователя.
pub fn scratch_dir() -> PathBuf {
    if elevated() {
        windows_dir().join("Temp")
    } else {
        std::env::temp_dir()
    }
}

/// Настоящий путь файла, если он лежит в Program Files: туда пишет только
/// администратор. Процесс с правами запускает только такие программы.
pub fn in_program_files(path: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    program_files()
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .any(|d| real.starts_with(d))
        .then(
            || match real.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
                Some(s) if !s.starts_with("UNC\\") => PathBuf::from(s),
                _ => real.clone(),
            },
        )
}

pub use sys::{elevated, program_files, system_dir, windows_dir};

#[cfg(windows)]
mod sys {
    use std::fs::File;
    use std::io::{Error, Result};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use windows::core::{GUID, HSTRING};
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, FileDispositionInfo, FileRenameInfo, FileRenameInfoEx,
        GetFinalPathNameByHandleW, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
        FILE_NAME_NORMALIZED, FILE_RENAME_INFO,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System, FOLDERID_Windows,
        IsUserAnAdmin, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    fn err(e: windows::core::Error) -> Error {
        Error::from_raw_os_error(e.code().0 & 0xFFFF)
    }

    /// Процесс работает с правами администратора.
    pub fn elevated() -> bool {
        // SAFETY: функция без аргументов, только читает токен процесса.
        unsafe { IsUserAnAdmin().as_bool() }
    }

    fn known(id: &GUID) -> Option<PathBuf> {
        // SAFETY: строку выделяет Windows, освобождаем её CoTaskMemFree.
        unsafe {
            let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
            let s = p.to_string().ok();
            CoTaskMemFree(Some(p.0.cast()));
            s.filter(|s| !s.is_empty()).map(PathBuf::from)
        }
    }

    pub fn windows_dir() -> PathBuf {
        known(&FOLDERID_Windows).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    }

    pub fn system_dir() -> PathBuf {
        known(&FOLDERID_System).unwrap_or_else(|| windows_dir().join("System32"))
    }

    /// `Program Files` и `Program Files (x86)`.
    pub fn program_files() -> Vec<PathBuf> {
        [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86]
            .into_iter()
            .filter_map(known)
            .collect()
    }

    pub fn create(path: &Path) -> Result<File> {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    fn final_path(f: &File) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        loop {
            // SAFETY: хэндл жив до конца вызова, буфер наш.
            let n = unsafe {
                GetFinalPathNameByHandleW(HANDLE(f.as_raw_handle()), &mut buf, FILE_NAME_NORMALIZED)
            } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                use std::os::windows::ffi::OsStringExt;
                return Some(std::ffi::OsString::from_wide(&buf[..n]).into());
            }
            buf.resize(n + 1, 0);
        }
    }

    /// Открытый файл лежит именно по пути `path` (настоящему).
    pub fn is_at(f: &File, path: &Path) -> bool {
        match final_path(f) {
            Some(p) => {
                p.as_os_str().to_string_lossy().to_lowercase()
                    == path.as_os_str().to_string_lossy().to_lowercase()
            }
            // Том, где настоящих путей не узнать: тогда их нет и у каталога
            None => path
                .parent()
                .is_some_and(|d| std::fs::canonicalize(d).is_err()),
        }
    }

    /// Переименовать открытый файл, заменив `to`.
    pub fn rename(f: &File, to: &Path) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        const REPLACE: u32 = 1;
        const POSIX: u32 = 2;
        let name: Vec<u16> = to.as_os_str().encode_wide().collect();
        let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let size = (head + (name.len() + 1) * 2).max(std::mem::size_of::<FILE_RENAME_INFO>());
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        let set = |class, flags| {
            // SAFETY: буфер выровнен по 8 байт и вмещает структуру вместе с
            // именем и нулём в конце; хэндл открыт с правом DELETE.
            unsafe {
                (*info).Anonymous.Flags = flags;
                (*info).FileNameLength = (name.len() * 2) as u32;
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    info.cast::<u8>().add(head).cast::<u16>(),
                    name.len(),
                );
                SetFileInformationByHandle(
                    HANDLE(f.as_raw_handle()),
                    class,
                    info.cast(),
                    size as u32,
                )
            }
        };
        // Как std::fs::rename: сначала POSIX (заменяет и открытый файл),
        // на FAT и в сети — обычное
        set(FileRenameInfoEx, REPLACE | POSIX)
            .or_else(|_| set(FileRenameInfo, REPLACE))
            .map_err(err)
    }

    pub fn delete(f: &File) {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: хэндл открыт с правом DELETE, структура живёт до конца вызова.
        let _ = unsafe {
            SetFileInformationByHandle(
                HANDLE(f.as_raw_handle()),
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
    }

    /// Дескриптор безопасности из SDDL; освобождается сам.
    pub struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        pub fn parse(sddl: &str) -> Result<Self> {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: строка жива до конца вызова, sd — наш.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    &HSTRING::from(sddl),
                    1,
                    &mut sd,
                    None,
                )
            }
            .map_err(err)?;
            Ok(Self(sd))
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: память выделила Windows, освобождается один раз.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0 .0)));
            }
        }
    }

    /// Создать каталог сразу с нужными правами. Уже есть — ошибка.
    pub fn create_dir(path: &Path, sddl: &str) -> Result<()> {
        let sd = Descriptor::parse(sddl)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0 .0,
            bInheritHandle: false.into(),
        };
        // SAFETY: дескриптор и строка живы до конца вызова.
        unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&sa)) }.map_err(err)
    }
}

#[cfg(not(windows))]
mod sys {
    use std::path::{Path, PathBuf};

    pub fn elevated() -> bool {
        false
    }
    pub fn windows_dir() -> PathBuf {
        PathBuf::from("/")
    }
    pub fn system_dir() -> PathBuf {
        PathBuf::from("/usr/bin")
    }
    pub fn program_files() -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn create(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
    pub fn is_at(_: &std::fs::File, path: &Path) -> bool {
        path.is_file()
    }
    pub fn create_dir(_: &Path, _: &str) -> std::io::Result<()> {
        Err(std::io::Error::other("@windows_only"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!(
            "smoky-guard-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn writes_and_replaces_without_leftovers() {
        let d = tmp("write");
        let p = d.0.join("отчёт.json");
        write(&p, b"first, longer").unwrap();
        write(&p, b"second").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"second");
        assert_eq!(names(&d.0), ["отчёт.json"]);
        // Не дошло до commit — следов нет
        drop(NewFile::create(&d.0.join("x.zip")).unwrap());
        assert_eq!(names(&d.0), ["отчёт.json"]);
    }

    #[cfg(windows)]
    fn junction(link: &Path, to: &Path) -> bool {
        std::process::Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(to)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Каталог данных за ссылкой (перенесённый профиль) работает, а каталог,
    /// ставший ссылкой после проверки, — нет, и чужое место не тронуто.
    #[cfg(windows)]
    #[test]
    fn folder_swapped_for_a_link_is_refused() {
        let d = tmp("link");
        let other = d.0.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("scan.json"), "keep").unwrap();
        let link = d.0.join("link");
        if !junction(&link, &other) {
            return;
        }
        write(&link.join("ok.json"), b"x").unwrap();
        assert_eq!(names(&other), ["ok.json", "scan.json"]);

        let path = real_dir(&d.0).join("link").join("scan.json");
        assert!(write_real(&path, b"evil").is_err());
        assert_eq!(std::fs::read(other.join("scan.json")).unwrap(), b"keep");
        assert_eq!(names(&other), ["ok.json", "scan.json"]);
        std::fs::remove_dir(&link).unwrap();
    }

    /// Пока файл открыт, его каталог не переименовать и не подменить.
    #[cfg(windows)]
    #[test]
    fn open_file_pins_its_folder() {
        let d = tmp("pin");
        let dir = d.0.join("a").join("b");
        std::fs::create_dir_all(&dir).unwrap();
        let f = NewFile::create(&dir.join("x")).unwrap();
        assert!(std::fs::rename(d.0.join("a"), d.0.join("c")).is_err());
        assert!(std::fs::remove_dir_all(&dir).is_err());
        f.commit().unwrap();
        assert!(dir.join("x").is_file());
    }

    #[test]
    fn admin_folder_rights() {
        assert!(!admin_sddl(None).unwrap().contains("FRFX"));
        let s = admin_sddl(Some("S-1-5-21-1-2-3-1001")).unwrap();
        assert!(s.contains("(A;OICI;FRFX;;;S-1-5-21-1-2-3-1001)"));
        #[cfg(windows)]
        assert!(sys::Descriptor::parse(&s).is_ok());
        for bad in ["", "S-1-", "WD", "S-1-1-0)(A;OICI;FA;;;WD"] {
            assert!(admin_sddl(Some(bad)).is_none(), "{bad}");
        }
        // Создать такой каталог может только администратор (так в CI)
        if elevated() {
            let d = admin_dir(None).unwrap();
            let path = d.0.clone();
            std::fs::write(path.join("x"), "1").unwrap();
            drop(d);
            assert!(!path.exists());
        }
    }

    #[cfg(windows)]
    #[test]
    fn system_folders_come_from_windows() {
        assert!(system_dir().join("schtasks.exe").is_file());
        let pf = program_files();
        assert!(!pf.is_empty());
        let inside = std::fs::read_dir(&pf[0]).unwrap().flatten().next();
        if let Some(e) = inside {
            assert!(in_program_files(&e.path()).is_some());
        }
        assert!(in_program_files(&std::env::temp_dir()).is_none());
    }
}
