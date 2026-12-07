//! Обманчивые имена файлов: символ RLO и двойное расширение.

use crate::rules::FileNameRules;

/// Почему имя файла обманчиво.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeceptiveName {
    pub reason: String,
    pub mitre: &'static str,
}

/// Символы управления направлением текста: RLO, RLE, RLI и т.п. В имени
/// файла они нужны только для того, чтобы спрятать настоящее расширение.
const BIDI: &[char] = &[
    '\u{202E}', '\u{202D}', '\u{202B}', '\u{202A}', '\u{2067}', '\u{2066}', '\u{2068}',
];

/// Проверить имя файла (без каталога).
pub fn deceptive(name: &str, rules: &FileNameRules) -> Option<DeceptiveName> {
    if name.contains(BIDI) {
        let shown: String = name.chars().filter(|c| !BIDI.contains(c)).collect();
        return Some(DeceptiveName {
            reason: format!("Right-to-left override character in file name ({shown})"),
            mitre: "T1036.002",
        });
    }
    let lower = name.to_lowercase();
    let (stem, ext) = lower.rsplit_once('.')?;
    if !rules.executable_extensions.iter().any(|e| e == ext) {
        return None;
    }
    // Пробелы и подчёркивания перед настоящим расширением прячут его в
    // проводнике: «счёт.pdf        .exe»
    let stem = stem.trim_end_matches([' ', '_', '\u{3000}', '\u{00A0}']);
    let (_, decoy) = stem.rsplit_once('.')?;
    if rules.decoy_extensions.iter().any(|e| e == decoy.trim()) {
        return Some(DeceptiveName {
            reason: format!("Double extension: .{} disguised as .{}", ext, decoy.trim()),
            mitre: "T1036.007",
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Rules;

    fn check(name: &str) -> Option<DeceptiveName> {
        deceptive(name, &Rules::builtin().files)
    }

    #[test]
    fn double_extension() {
        assert_eq!(check("Invoice.PDF.exe").unwrap().mitre, "T1036.007");
        assert!(check("photo.jpg      .scr").is_some());
        assert!(check("report.docx.lnk").is_some());
        assert!(check("setup.1.2.exe").is_none());
        assert!(check("archive.tar.gz").is_none());
        assert!(check("notes.txt").is_none());
        assert!(check("app.exe").is_none());
        assert!(check(".exe").is_none());
    }

    #[test]
    fn rlo_in_name() {
        let d = check("photo\u{202E}gpj.exe").unwrap();
        assert_eq!(d.mitre, "T1036.002");
        assert!(d.reason.contains("photogpj.exe"));
    }
}
