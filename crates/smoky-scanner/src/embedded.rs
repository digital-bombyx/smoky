//! Программа под видом другого файла: PE с расширением картинки или
//! документа и PE, спрятанный внутри картинки, PDF, RTF или звука.
//!
//! Загрузчики держат полезную нагрузку в таких файлах, чтобы она не
//! выглядела программой. Ищется целый заголовок PE без шифрования; в
//! сжатых и зашифрованных данных его не видно.

use crate::scan::RuleMatch;

/// Расширения, под которыми программы не бывает.
const HARMLESS_EXT: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "txt", "log", "csv", "pdf", "rtf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "wav", "avi", "mkv", "html", "htm", "xml",
    "json", "css", "ttf", "otf", "woff", "woff2", "zip", "rar", "7z",
];

/// Файл, внутри которого программе делать нечего: PNG, JPEG, GIF, PDF,
/// RTF, WAV. Архивы и установщики сюда не входят.
pub fn is_carrier(head: &[u8]) -> bool {
    [
        &b"\x89PNG"[..],
        b"\xff\xd8\xff",
        b"GIF8",
        b"%PDF",
        b"{\\rt",
        b"RIFF",
    ]
    .iter()
    .any(|m| head.starts_with(m))
}

/// С этого места начинается правдоподобный PE.
fn pe_at(d: &[u8]) -> bool {
    let u16_at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let Some(lfanew) = d
        .get(0x3c..0x40)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    else {
        return false;
    };
    d.starts_with(b"MZ")
        && (0x40..=0x1000).contains(&lfanew)
        && d.get(lfanew..lfanew + 4) == Some(b"PE\0\0")
        // x86, x64, ARM64
        && matches!(u16_at(lfanew + 4), Some(0x014c | 0x8664 | 0xaa64))
        && matches!(u16_at(lfanew + 6), Some(1..=96))
        && matches!(u16_at(lfanew + 24), Some(0x010b | 0x020b))
}

/// Проверить файл `name` с содержимым `data`.
pub fn hidden_program(name: &str, data: &[u8], location: &str) -> Option<RuleMatch> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let (rule, description, mitre) = if pe_at(data) {
        if !HARMLESS_EXT.contains(&ext.as_str()) {
            return None;
        }
        (
            "SMOKY_Disguised_Program",
            format!("A program saved with the .{ext} extension"),
            "T1036.008",
        )
    } else if is_carrier(data) {
        let at = data
            .windows(2)
            .enumerate()
            .skip(1)
            .find(|(i, w)| *w == b"MZ" && pe_at(&data[*i..]))?
            .0;
        (
            "SMOKY_Program_Inside_File",
            format!("A program is hidden inside this file at offset {at}"),
            "T1027.009",
        )
    } else {
        return None;
    };
    Some(RuleMatch {
        rule: rule.into(),
        namespace: "smoky-heuristics".into(),
        description,
        author: "smoky".into(),
        score: 70,
        reference: format!("MITRE ATT&CK {mitre}"),
        location: location.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_inside_and_disguised() {
        let pe = crate::pe::tests::packed_injector();
        assert!(pe_at(&pe));
        let mut png = b"\x89PNG\r\n\x1a\nMZ not a program".to_vec();
        assert!(hidden_program("a.png", &png, "").is_none());
        let at = png.len();
        png.extend(&pe);
        let m = hidden_program("a.png", &png, "x").unwrap();
        assert_eq!(m.rule, "SMOKY_Program_Inside_File");
        assert!(m.description.ends_with(&format!("offset {at}")));
        assert_eq!(m.location, "x");

        assert_eq!(
            hidden_program("photo.JPG", &pe, "").unwrap().rule,
            "SMOKY_Disguised_Program"
        );
        // Обычные программы и модули с редкими расширениями
        for ok in ["a.exe", "b.dll", "c.pyd", "noext", "d.node"] {
            assert!(hidden_program(ok, &pe, "").is_none(), "{ok}");
        }
        // Установщик с программами внутри — не носитель
        let mut setup = pe.clone();
        setup.extend(&pe);
        assert!(hidden_program("setup.exe", &setup, "").is_none());
    }
}
