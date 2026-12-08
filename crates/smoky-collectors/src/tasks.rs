//! Задачи планировщика (аналог `Get-IRScheduledTasks`).
//!
//! Читаем XML-описания задач прямо из `%SystemRoot%\System32\Tasks`, без
//! COM ITaskService: это проще и быстрее. Нужны права администратора.
//! Берём включённые задачи не из `\Microsoft\Windows\`.

use regex::Regex;
use smoky_core::snapshot::ScheduledTask;
use std::path::Path;
use std::sync::LazyLock;

static COMMAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<Command>(.*?)</Command>").unwrap());
static ARGUMENTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<Arguments>(.*?)</Arguments>").unwrap());
static TRIGGERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<Triggers>(.*?)</Triggers>").unwrap());
static TRIGGER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(\w+Trigger)\b").unwrap());
static SETTINGS_ENABLED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<Settings>.*?<Enabled>\s*false\s*</Enabled>.*?</Settings>").unwrap()
});

/// Текст файла задачи: UTF-16 LE с BOM (обычно) или UTF-8.
pub fn decode(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes))
            .into_owned()
    }
}

fn unescape(s: &str) -> String {
    s.trim()
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Разобрать XML задачи. `None` — задача выключена.
pub fn parse(name: &str, path: &str, xml: &str) -> Option<ScheduledTask> {
    if SETTINGS_ENABLED.is_match(xml) {
        return None;
    }
    let all = |re: &Regex| {
        re.captures_iter(xml)
            .map(|c| unescape(&c[1]))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let triggers = TRIGGERS
        .captures(xml)
        .map(|c| {
            TRIGGER
                .captures_iter(&c[1])
                .map(|t| t[1].to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();
    Some(ScheduledTask {
        name: name.to_string(),
        path: path.to_string(),
        actions: all(&COMMAND),
        arguments: smoky_core::redact::command_line(&all(&ARGUMENTS)),
        triggers,
    })
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<ScheduledTask>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk(root, &p, out);
            continue;
        }
        let rel_dir = p
            .parent()
            .and_then(|d| d.strip_prefix(root).ok())
            .map(|d| d.to_string_lossy().replace('/', "\\"))
            .unwrap_or_default();
        let task_path = if rel_dir.is_empty() {
            "\\".to_string()
        } else {
            format!("\\{rel_dir}\\")
        };
        // Папку \Microsoft\Windows\ не пропускаем: там любят прятаться.
        // Шум от штатных задач отсекает анализ (программа из System32 без
        // подозрительных аргументов)
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(t) = parse(&name, &task_path, &decode(&bytes)) {
            out.push(t);
        }
    }
}

pub fn collect(system_root: &str) -> Vec<ScheduledTask> {
    let root = Path::new(system_root).join("System32").join("Tasks");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort_by(|a, b| (&a.path, &a.name).cmp(&(&b.path, &b.name)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec><Command>"C:\Users\u\AppData\Roaming\upd.exe"</Command><Arguments>-q &amp; -s</Arguments></Exec>
  </Actions>
</Task>"#;

    #[test]
    fn parses_task_xml() {
        let t = parse("Updater", "\\", XML).unwrap();
        assert_eq!(t.actions, r#""C:\Users\u\AppData\Roaming\upd.exe""#);
        assert_eq!(t.arguments, "-q & -s");
        assert_eq!(t.triggers, "LogonTrigger; TimeTrigger");
    }

    #[test]
    fn disabled_task_skipped() {
        let xml = XML.replace("<Settings><Enabled>true", "<Settings><Enabled>false");
        assert!(parse("Updater", "\\", &xml).is_none());
    }

    #[test]
    fn decodes_utf16_with_bom() {
        let mut bytes = vec![0xFF, 0xFE];
        for u in "<Task/>".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode(&bytes), "<Task/>");
    }
}
