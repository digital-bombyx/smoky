//! Как база сигнатур лежит на диске.
//!
//! Правила YARA по определению содержат куски вредоносного кода: строки
//! веб-шеллов, шелл-код, команды. Антивирусы (тот же Defender) видят их в
//! открытом `.yar` или в скомпилированном кэше и поднимают тревогу на саму
//! базу. Поэтому пакет YARA Forge и кэш хранятся закодированными (XOR с
//! ключом и метка в начале) и раскодируются только в памяти. Это не защита
//! от чтения, а способ не мешать другим антивирусам.
//!
//! Свои правила из `custom\` остаются обычным текстом: их пишет человек.

pub mod guard;

/// Метка закодированного файла.
const MAGIC: &[u8] = b"SMOKYDB1";
const KEY: &[u8] = b"smoky-signatures-are-not-malware";

fn xor(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
}

/// Закодировать данные для записи на диск.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + data.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(data);
    xor(&mut out[MAGIC.len()..]);
    out
}

/// Раскодировать прочитанное с диска. Файл без метки (свои правила, база
/// от старых версий smoky) возвращается как есть.
pub fn decode(mut data: Vec<u8>) -> Vec<u8> {
    if data.starts_with(MAGIC) {
        data.drain(..MAGIC.len());
        xor(&mut data);
    }
    data
}

/// Прочитать файл и раскодировать.
pub fn read(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path).map(decode)
}

/// Закодировать и записать файл атомарно (временный файл + переименование):
/// оборванная запись не оставит битый файл.
pub fn write(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    write_atomic(path, &encode(data))
}

/// Записать файл атомарно: во временный рядом, затем переименовать.
///
/// С правами администратора — через [`guard::write`]: каталог пользователя
/// могли подменить ссылкой на чужое место.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if guard::elevated() {
        return guard::write(path, data);
    }
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_hides_text() {
        let text = b"rule webshell { strings: $a = \"eval($_POST\" condition: $a }";
        let enc = encode(text);
        assert!(enc.starts_with(MAGIC));
        assert!(!enc.windows(10).any(|w| w == b"eval($_POS"));
        assert_eq!(decode(enc), text);
    }

    #[test]
    fn plain_passes_through() {
        assert_eq!(
            decode(b"rule a { condition: true }".to_vec()),
            b"rule a { condition: true }"
        );
    }
}
