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

/// Подделка под системное имя с одной опечаткой: `svhcost` вместо
/// `svchost`. `base` — имя без `.exe`; `known` — настоящие имена (они не
/// подделки, даже если отличаются от цели на одну букву, как `taskhost` и
/// `taskhostw`). Возвращает имя, под которое подделываются.
pub fn lookalike<'a>(
    base: &str,
    targets: &'a [String],
    known: &std::collections::HashSet<String>,
) -> Option<&'a str> {
    let base = base.to_lowercase();
    // Короткие имена совпадают с системными случайно
    if base.chars().count() < 5 || known.contains(&base) {
        return None;
    }
    targets
        .iter()
        .find(|t| t.as_str() != base && one_edit(&base, t))
        .map(String::as_str)
}

/// Строки отличаются ровно на одну правку: вставку, удаление, замену
/// символа или перестановку двух соседних.
fn one_edit(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (short, long) = if a.len() <= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    match long.len() - short.len() {
        0 => {
            let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
            match diff.as_slice() {
                [_] => true,
                [i, j] => *j == i + 1 && a[*i] == b[*j] && a[*j] == b[*i],
                _ => false,
            }
        }
        1 => {
            let i = (0..short.len())
                .find(|&i| short[i] != long[i])
                .unwrap_or(short.len());
            short[i..] == long[i + 1..]
        }
        _ => false,
    }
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
    #[test]
    fn lookalike_names() {
        let targets: Vec<String> = ["svchost", "lsass", "taskhostw"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let known: std::collections::HashSet<String> =
            ["svchost", "lsass", "taskhostw", "taskhost"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        let l = |n: &str| lookalike(n, &targets, &known);
        assert_eq!(l("svhcost"), Some("svchost")); // перестановка
        assert_eq!(l("scvhost"), Some("svchost"));
        assert_eq!(l("svchosts"), Some("svchost")); // вставка
        assert_eq!(l("svchst"), Some("svchost")); // удаление
        assert_eq!(l("SVCH0ST"), Some("svchost")); // замена, регистр
        assert_eq!(l("lsas"), None); // короче 5 символов
        assert_eq!(l("isass"), Some("lsass"));
        assert_eq!(l("svchost"), None); // само имя
        assert_eq!(l("taskhost"), None); // настоящее имя
        assert_eq!(l("svchoost1"), None); // две правки
        assert_eq!(l("chrome"), None);
    }
}
