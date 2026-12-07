//! Энтропия Шеннона и поиск обфускации в командной строке.
//! Порт `Get-StringEntropy` и `Test-HighEntropyCommandLine` из IRScout.

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Энтропия Шеннона строки (бит на символ), округлённая до 3 знаков.
pub fn shannon(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_default() += 1;
    }
    let len = len as f64;
    let e: f64 = freq
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum();
    (e * 1000.0).round() / 1000.0
}

/// Порог энтропии аргументов: легитимные флаги+UA+пути дают до ~5.2
/// (замерено на WebView2), случайная обфускация — 5.7+.
pub const ENTROPY_THRESHOLD: f64 = 5.5;

static QUOTED_FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^"[^"]+"\s*(.*)$"#).unwrap());
static PLAIN_FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\S+\s+(.*)$").unwrap());
static CHROMIUM_B64: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)--(gpu-preferences|variations-seed(-signature)?)=[A-Za-z0-9+/=%]+").unwrap()
});
static GUID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}").unwrap());
static NUM_TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d+(:\d+)?\b").unwrap());
static B64_BLOB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=]{100,}").unwrap());
static HEX_0X: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b0x[0-9a-f]+\b").unwrap());
static HEX_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[0-9a-f]{20,99}\b").unwrap());

/// Убрать все вхождения `needle` без учёта ASCII-регистра.
fn remove_ci(haystack: &str, needle: &str) -> String {
    let n = needle.len();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack.len() - i >= n
            && haystack.is_char_boundary(i + n)
            && haystack[i..i + n].eq_ignore_ascii_case(needle)
        {
            i += n;
            continue;
        }
        let ch = haystack[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8().max(1);
    }
    out
}

/// Есть ли в АРГУМЕНТАХ командной строки признаки обфускации.
///
/// Аргументы нормализуются: вычищаются путь к exe, Chromium-флаги с
/// base64, GUID'ы, числовые и hex-токены. Непрерывный base64-блоб
/// ≥100 символов ловится отдельно: у base64 от UTF-16 (как в
/// `-EncodedCommand`) энтропия низкая (~4.6), порогом его не поймать.
pub fn is_high_entropy_cmdline(cmdline: &str, exe_path: Option<&str>) -> bool {
    if cmdline.is_empty() {
        return false;
    }
    let mut args = match exe_path.filter(|p| !p.is_empty()) {
        // Без регулярки на каждый процесс: регистронезависимое (ASCII)
        // удаление подстроки
        Some(exe) => remove_ci(cmdline, exe),
        None => {
            if let Some(c) = QUOTED_FIRST.captures(cmdline) {
                c[1].to_string()
            } else if let Some(c) = PLAIN_FIRST.captures(cmdline) {
                c[1].to_string()
            } else {
                cmdline.to_string()
            }
        }
    };
    args = args.trim_matches(|c| c == '"' || c == ' ').to_string();
    args = CHROMIUM_B64.replace_all(&args, "").into_owned();
    args = GUID.replace_all(&args, "").into_owned();
    args = NUM_TOKEN.replace_all(&args, "").into_owned();
    if args.chars().count() < 50 {
        return false;
    }
    if B64_BLOB.is_match(&args) {
        return true;
    }
    // Hex-идентификаторы вычищаются ПОСЛЕ блоб-проверки,
    // чтобы не ослабить детект hex-пейлоадов.
    args = HEX_0X.replace_all(&args, "").into_owned();
    args = HEX_ID.replace_all(&args, "").into_owned();
    shannon(&args) > ENTROPY_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_basics() {
        assert_eq!(shannon(""), 0.0);
        assert_eq!(shannon("aaaa"), 0.0);
        assert_eq!(shannon("ab"), 1.0);
    }

    #[test]
    fn encoded_command_detected() {
        let blob = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB4AGEAbQBwAGwAZQAnACkA";
        let cmd = format!("powershell.exe -NoP -EncodedCommand {blob}");
        assert!(is_high_entropy_cmdline(&cmd, None));
    }

    #[test]
    fn ordinary_cmdline_is_clean() {
        let cmd = r#""C:\Program Files\App\app.exe" --type=renderer --lang=ru --field-trial-handle=1234:5678 --enable-features=Foo,Bar"#;
        assert!(!is_high_entropy_cmdline(cmd, None));
        assert!(!is_high_entropy_cmdline("notepad.exe C:\\file.txt", None));
    }

    #[test]
    fn exe_path_removed_case_insensitive() {
        let cmd = r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p";
        assert!(!is_high_entropy_cmdline(
            cmd,
            Some(r"c:\windows\system32\svchost.exe")
        ));
    }
}
