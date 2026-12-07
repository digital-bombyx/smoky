//! Пункт «Проверить в smoky» в контекстном меню проводника и разбор
//! командной строки.
//!
//! Меню регистрируется в `HKCU\Software\Classes` для файлов (`*`), папок и
//! дисков — права администратора не нужны. Проводник запускает
//! `smoky.exe --scan "<путь>"`; если smoky уже открыт, путь передаётся в
//! открытое окно (плагин single-instance), а не в новое.
//!
//! В Windows 11 классические пункты меню находятся в «Показать
//! дополнительные параметры».

/// Флаг, с которым проводник запускает smoky.
pub const SCAN_FLAG: &str = "--scan";
/// Зарегистрировать меню и выйти (для установщика).
pub const REGISTER_FLAG: &str = "--register-shell";
/// Убрать меню и выйти (для удаления программы).
pub const UNREGISTER_FLAG: &str = "--unregister-shell";

/// Ключ verb'а под каждым из классов.
const VERB: &str = "smoky.scan";
const CLASSES: [&str; 3] = ["*", "Directory", "Drive"];

/// Пути для проверки из аргументов командной строки (без имени exe).
/// Всё после `--scan` — пути; без флага путей нет.
pub fn scan_paths(args: &[String]) -> Vec<String> {
    match args.iter().position(|a| a == SCAN_FLAG) {
        Some(i) => args[i + 1..]
            .iter()
            .filter(|a| !a.is_empty() && !a.starts_with("--"))
            .map(|a| fix_drive_arg(a))
            .collect(),
        None => Vec::new(),
    }
}

/// Проводник передаёт корень диска как `"D:\"`, а по правилам разбора
/// командной строки `\"` — это кавычка внутри аргумента: приходит `D:"`.
/// Возвращаем завершающий `\`.
fn fix_drive_arg(a: &str) -> String {
    match a.strip_suffix('"') {
        Some(rest) if rest.ends_with(':') => format!("{rest}\\"),
        Some(rest) => rest.to_string(),
        None => a.to_string(),
    }
}

/// Подпись пункта меню на языке интерфейса.
pub fn label(lang: &str) -> &'static str {
    if lang == "ru" {
        "Проверить в smoky"
    } else {
        "Scan with smoky"
    }
}

/// Команда, которую выполнит проводник.
fn command(exe: &std::path::Path) -> String {
    format!("\"{}\" {SCAN_FLAG} \"%1\"", exe.display())
}

#[derive(serde::Serialize)]
pub struct Status {
    pub registered: bool,
    /// Пункт есть, но запускает другой smoky.exe (например, старую копию).
    pub other_exe: bool,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    fn classes() -> std::io::Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            "Software\\Classes",
            winreg::enums::KEY_READ | winreg::enums::KEY_WRITE,
        )
    }

    fn notify() {
        use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
        unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None) };
    }

    pub fn register(lang: &str) -> std::io::Result<()> {
        let exe = std::env::current_exe()?;
        let cls = classes()?;
        for c in CLASSES {
            let (verb, _) = cls.create_subkey(format!("{c}\\shell\\{VERB}"))?;
            verb.set_value("", &label(lang))?;
            verb.set_value("MUIVerb", &label(lang))?;
            verb.set_value("Icon", &format!("\"{}\",0", exe.display()))?;
            // Несколько выделенных файлов — по одному запуску на файл,
            // single-instance собирает их в одно окно
            verb.set_value("MultiSelectModel", &"Player")?;
            let (cmd, _) = verb.create_subkey("command")?;
            cmd.set_value("", &command(&exe))?;
        }
        notify();
        Ok(())
    }

    pub fn unregister() -> std::io::Result<()> {
        let cls = classes()?;
        for c in CLASSES {
            match cls.delete_subkey_all(format!("{c}\\shell\\{VERB}")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        notify();
        Ok(())
    }

    pub fn status() -> Status {
        let cmd: Option<String> = classes()
            .ok()
            .and_then(|c| c.open_subkey(format!("*\\shell\\{VERB}\\command")).ok())
            .and_then(|k| k.get_value("").ok());
        let ours = std::env::current_exe().ok().map(|e| command(&e));
        Status {
            registered: cmd.is_some(),
            other_exe: matches!((&cmd, &ours), (Some(c), Some(o)) if !c.eq_ignore_ascii_case(o)),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    fn unsupported() -> std::io::Error {
        std::io::Error::other("только в Windows")
    }
    pub fn register(_lang: &str) -> std::io::Result<()> {
        Err(unsupported())
    }
    pub fn unregister() -> std::io::Result<()> {
        Err(unsupported())
    }
    pub fn status() -> Status {
        Status {
            registered: false,
            other_exe: false,
        }
    }
}

pub use imp::{register, status, unregister};

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn paths_after_flag() {
        assert_eq!(
            scan_paths(&s(&["--scan", "C:\\a b\\x.exe", "D:\\"])),
            s(&["C:\\a b\\x.exe", "D:\\"])
        );
        // Корень диска из меню проводника приходит как `D:"`
        assert_eq!(scan_paths(&s(&["--scan", "D:\""])), s(&["D:\\"]));
        assert!(scan_paths(&s(&[])).is_empty());
        assert!(scan_paths(&s(&["C:\\x.exe"])).is_empty());
    }

    #[test]
    fn command_quotes_exe_and_arg() {
        let c = command(std::path::Path::new("C:\\Program Files\\smoky\\smoky.exe"));
        assert_eq!(c, "\"C:\\Program Files\\smoky\\smoky.exe\" --scan \"%1\"");
    }
}
