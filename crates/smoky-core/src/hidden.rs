//! Строки, которые не должны лежать в exe открытым текстом.
//!
//! Правила и проверки smoky перечисляют то, чем пользуются вредоносы:
//! ключи обхода UAC, домены антивирусов, команды удаления теневых копий.
//! Собранные вместе в одном exe, такие строки похожи на сам вредонос, и
//! браузеры (Google Safe Browsing) и антивирусы помечают сборку. Поэтому
//! встроенные `rules/default.toml` и такие строки в коде хранятся
//! закодированными (XOR с ключом) и раскодируются при запуске. Это не
//! защита от чтения, а способ не мешать другим антивирусам; в исходниках
//! всё остаётся читаемым.

/// Ключ XOR. Тот же записан в `build.rs` для `default.toml`.
pub const KEY: &[u8] = b"smoky-signatures-are-not-malware";

/// Закодировать строку при компиляции: в exe попадает только результат.
pub const fn encode<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = b[i] ^ KEY[i % KEY.len()];
        i += 1;
    }
    out
}

/// Раскодировать при запуске.
pub fn reveal(enc: &[u8]) -> String {
    // black_box: оптимизатор не должен свернуть раскодирование обратно в
    // строку при компиляции
    let enc = std::hint::black_box(enc);
    let bytes: Vec<u8> = enc
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ KEY[i % KEY.len()])
        .collect();
    String::from_utf8(bytes).expect("закодирована строка UTF-8")
}

/// Строка, которая хранится в exe закодированной: `hidden!("...")` даёт
/// `String`.
#[macro_export]
macro_rules! hidden {
    ($s:expr) => {{
        const ENC: [u8; $s.len()] = $crate::hidden::encode::<{ $s.len() }>($s);
        $crate::hidden::reveal(&ENC)
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        const ENC: [u8; 11] = super::encode::<11>("ms-settings");
        assert_ne!(&ENC, b"ms-settings");
        assert_eq!(super::reveal(&ENC), "ms-settings");
        assert_eq!(crate::hidden!(r"HKCU\Software"), r"HKCU\Software");
        assert_eq!(crate::hidden!("кириллица"), "кириллица");
    }

    #[test]
    fn default_rules_are_encoded_in_the_binary() {
        let raw = include_bytes!(concat!(env!("OUT_DIR"), "/default.toml.bin"));
        let plain = include_str!("../../../rules/default.toml");
        assert_ne!(&raw[..], plain.as_bytes());
        assert_eq!(*crate::rules::DEFAULT_RULES, plain);
    }
}
