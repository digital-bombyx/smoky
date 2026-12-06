//! Триаж с правами администратора из окна без прав.
//!
//! Окно smoky работает без прав: иначе Windows не пускает в него
//! перетаскивание из проводника. Триажу права нужны, поэтому он запускает
//! копию `smoky.exe` в режиме исполнителя через UAC (`runas`). Исполнитель
//! ничего не показывает, а прогресс и итог пишет строками JSON в файл,
//! который окно читает, пока исполнитель работает.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Аргумент командной строки, по которому `smoky.exe` работает исполнителем.
pub const WORKER_FLAG: &str = "--triage-worker";

/// Сообщение исполнителя окну.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Msg {
    Progress {
        step: usize,
        total: usize,
        what: String,
    },
    Done {
        report_path: String,
    },
    Error {
        message: String,
    },
}

/// Аргументы исполнителя: `<каталог данных> <файл сообщений> [--no-baseline]`.
/// Возвращает код выхода.
pub fn worker(args: &[String]) -> i32 {
    let (Some(data_dir), Some(chan)) = (args.first(), args.get(1)) else {
        return 2;
    };
    let no_baseline = args.iter().any(|a| a == "--no-baseline");
    // Админская сессия может видеть другой профиль: данные — те же, что у окна.
    // Потоков ещё нет, так что менять окружение безопасно.
    std::env::set_var("SMOKY_DATA_DIR", data_dir);

    let Ok(mut out) = std::fs::OpenOptions::new().append(true).open(chan) else {
        return 3;
    };
    let mut send = |m: &Msg| {
        if let Ok(line) = serde_json::to_string(m) {
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    };
    // Окно просит отменить, создавая файл `<канал>.cancel`
    let cancel_file = cancel_path(Path::new(chan));
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let opts = smoky_app::TriageOptions {
        no_baseline,
        cancel: Some(cancel.clone()),
        ..Default::default()
    };
    let res = smoky_app::triage(&opts, &mut |step, total, what| {
        if cancel_file.exists() {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        send(&Msg::Progress {
            step,
            total,
            what: what.to_string(),
        })
    });
    let _ = std::fs::remove_file(&cancel_file);
    match res {
        Ok(r) => {
            send(&Msg::Done {
                report_path: r.report_path.display().to_string(),
            });
            0
        }
        Err(e) => {
            send(&Msg::Error {
                message: e.to_string(),
            });
            1
        }
    }
}

/// Разобрать новые целые строки файла сообщений начиная с `pos`; `pos`
/// сдвигается за последнюю обработанную строку.
fn read_new(data: &[u8], pos: &mut usize) -> Vec<Msg> {
    let Some(rest) = data.get(*pos..) else {
        return Vec::new();
    };
    let Some(end) = rest.iter().rposition(|&b| b == b'\n') else {
        return Vec::new();
    };
    let chunk = &rest[..=end];
    *pos += end + 1;
    String::from_utf8_lossy(chunk)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Аргумент для командной строки Windows в кавычках. Завершающие `\`
/// убираем, иначе `\"` экранирует кавычку.
fn quote(p: &Path) -> String {
    let s = p.display().to_string();
    format!("\"{}\"", s.trim_end_matches('\\'))
}

/// Файл-флаг отмены рядом с файлом сообщений.
pub fn cancel_path(chan: &Path) -> PathBuf {
    let mut s = chan.as_os_str().to_owned();
    s.push(".cancel");
    PathBuf::from(s)
}

/// Запустить триаж с правами и дождаться отчёта. `cancelled()` опрашивается
/// в цикле ожидания: при отмене исполнитель останавливается после текущего шага.
#[cfg(windows)]
pub fn run(
    no_baseline: bool,
    progress: &mut dyn FnMut(usize, usize, &str),
    cancelled: &dyn Fn() -> bool,
) -> Result<PathBuf, String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::WaitForSingleObject;
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let chan =
        std::env::temp_dir().join(format!("smoky-triage-{}-{stamp}.jsonl", std::process::id()));
    std::fs::write(&chan, b"").map_err(|e| format!("{}: {e}", chan.display()))?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut params = format!(
        "{WORKER_FLAG} {} {}",
        quote(&smoky_app::paths::data_dir()),
        quote(&chan)
    );
    if no_baseline {
        params.push_str(" --no-baseline");
    }
    let verb = HSTRING::from("runas");
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        let _ = std::fs::remove_file(&chan);
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            "@uac_cancelled".into()
        } else {
            format!("@uac_failed|{e}")
        });
    }

    let mut pos = 0;
    let mut result = None;
    let cancel_file = cancel_path(&chan);
    let mut cancel_sent = false;
    loop {
        if !cancel_sent && cancelled() {
            cancel_sent = std::fs::write(&cancel_file, b"").is_ok();
        }
        let finished = unsafe { WaitForSingleObject(info.hProcess, 150) } == WAIT_OBJECT_0;
        let data = std::fs::read(&chan).unwrap_or_default();
        for m in read_new(&data, &mut pos) {
            match m {
                Msg::Progress { step, total, what } => progress(step, total, &what),
                Msg::Done { report_path } => result = Some(Ok(PathBuf::from(report_path))),
                Msg::Error { message } => result = Some(Err(message)),
            }
        }
        if finished {
            break;
        }
    }
    unsafe {
        let _ = CloseHandle(info.hProcess);
    }
    let _ = std::fs::remove_file(&chan);
    let _ = std::fs::remove_file(&cancel_file);
    result.unwrap_or_else(|| Err("@triage_no_result".into()))
}

#[cfg(not(windows))]
pub fn run(
    _no_baseline: bool,
    _progress: &mut dyn FnMut(usize, usize, &str),
    _cancelled: &dyn Fn() -> bool,
) -> Result<PathBuf, String> {
    Err("@windows_only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_complete_lines() {
        let a = serde_json::to_string(&Msg::Progress {
            step: 1,
            total: 13,
            what: "Процессы".into(),
        })
        .unwrap();
        let b = serde_json::to_string(&Msg::Done {
            report_path: "C:\\x\\scan.json".into(),
        })
        .unwrap();
        let mut pos = 0;
        let partial = format!("{a}\n{}", &b[..5]);
        assert_eq!(read_new(partial.as_bytes(), &mut pos).len(), 1);
        let full = format!("{a}\n{b}\n");
        let rest = read_new(full.as_bytes(), &mut pos);
        assert_eq!(
            rest,
            [Msg::Done {
                report_path: "C:\\x\\scan.json".into()
            }]
        );
        assert!(read_new(full.as_bytes(), &mut pos).is_empty());
    }

    #[test]
    fn quote_drops_trailing_backslash() {
        assert_eq!(quote(Path::new("C:\\data\\")), "\"C:\\data\"");
    }
}
