//! Документы Office, RTF и PDF: что документ сделает сам при открытии.
//!
//! Модуль только достаёт содержимое: исходники макросов VBA, внешние
//! шаблоны и объекты, поля DDE, макросы Excel 4.0, вложенные программы,
//! действия и JavaScript в PDF. Признаки и сочетания — данные в
//! `rules/default.toml` (`[office]`, `[pdf]`), оценка та же, что у
//! скриптов: один макрос или один JavaScript — не находка, находка —
//! сочетание («запускается сам» и «запускает программу»).
//!
//! Найденное вне макросов записывается строками с `@`: `@template <адрес>`,
//! `@object <адрес>`, `@dde <команда>`, `@xlm <формула>`, `@xlm-auto`,
//! `@package <имя файла>`, `@rtf-autoload`.
//!
//! Чего нет: макросов Excel 4.0 в старых `.xls` и `.xlsb`, документов с
//! паролем, скомпилированного p-code без исходника (VBA stomping) —
//! их ловят только сигнатуры YARA и ClamAV.

use crate::scan::RuleMatch;
use regex::Regex;
use smoky_core::rules::ScriptRules;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::LazyLock;

pub const OLE_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const RTF_MAGIC: &[u8] = b"{\\rt";
const PDF_MAGIC: &[u8] = b"%PDF-";

/// Сколько текста собирать из одного документа.
const MAX_TEXT: usize = 8 * 1024 * 1024;
/// Сколько распаковывать из потоков одного PDF.
const MAX_INFLATED: usize = 16 * 1024 * 1024;
/// Поток PDF больше этого — картинка или шрифт, а не скрипт.
const MAX_STREAM: usize = 2 * 1024 * 1024;
/// Потоков в одном OLE-файле.
const MAX_OLE_STREAMS: usize = 4096;

/// Документ, который разбирается целиком (не ZIP), по первым байтам.
pub fn is_document(head: &[u8]) -> bool {
    head.starts_with(OLE_MAGIC) || head.starts_with(RTF_MAGIC) || head.starts_with(PDF_MAGIC)
}

/// Проверить документ, прочитанный в память: `.doc`, `.xls`, `.rtf`, `.pdf`.
pub fn document_match(
    data: &[u8],
    office: &ScriptRules,
    pdf: &ScriptRules,
    location: &str,
) -> Option<RuleMatch> {
    if data.starts_with(PDF_MAGIC) {
        return crate::script::text_match(&pdf_text(data), pdf, "SMOKY_PDF_Heuristics", location);
    }
    let mut text = String::new();
    if data.starts_with(OLE_MAGIC) {
        ole_text(data, &mut text);
    } else if data.starts_with(RTF_MAGIC) {
        rtf_text(data, &mut text);
    }
    if text.is_empty() {
        return None;
    }
    crate::script::text_match(&text, office, "SMOKY_Office_Heuristics", location)
}

/// Документы Office на основе ZIP: признаки лежат в разных записях
/// (макрос — в `vbaProject.bin`, шаблон — в `settings.xml.rels`), поэтому
/// копятся по документу и оцениваются вместе. Ключ — путь документа внутри
/// архива, пустой — сам проверяемый файл.
#[derive(Default)]
pub struct OfficeZip {
    docs: BTreeMap<String, String>,
}

impl OfficeZip {
    /// Запись архива; `name` — путь внутри, вложенные архивы через `!`.
    pub fn feed(&mut self, name: &str, data: &[u8]) {
        let (doc, part) = name.rsplit_once('!').unwrap_or(("", name));
        let part = part.replace('\\', "/").to_lowercase();
        // Только части Office: иначе `.doc` в обычном архиве считался бы
        // частью «документа»-архива, а он проверяется отдельно
        let inside = ["word/", "xl/", "ppt/", "visio/", "_rels/"]
            .iter()
            .any(|p| part.starts_with(p));
        if !inside {
            return;
        }
        let mut text = String::new();
        if data.starts_with(OLE_MAGIC) {
            ole_text(data, &mut text);
        } else if part.ends_with(".rels") {
            rels_text(data, &mut text);
        } else if part.ends_with(".xml") {
            xml_text(&part, data, &mut text);
        }
        if text.is_empty() {
            return;
        }
        let all = self.docs.entry(doc.to_string()).or_default();
        if all.len() + text.len() <= MAX_TEXT {
            all.push_str(&text);
        }
    }

    /// Этот файл внутри архива — часть документа и уже учтён в `feed`.
    pub fn is_part(name: &str) -> bool {
        let part = name.rsplit('!').next().unwrap_or(name).to_lowercase();
        ["word/", "xl/", "ppt/", "visio/"]
            .iter()
            .any(|p| part.starts_with(p))
    }

    pub fn finish(self, rules: &ScriptRules) -> Vec<RuleMatch> {
        self.docs
            .into_iter()
            .filter_map(|(doc, text)| {
                crate::script::text_match(&text, rules, "SMOKY_Office_Heuristics", &doc)
            })
            .collect()
    }
}

fn line(out: &mut String, tag: &str, value: &str) {
    out.push('@');
    out.push_str(tag);
    out.push(' ');
    // Значение — одна строка: признаки ищутся в её пределах
    out.extend(
        value
            .chars()
            .take(4096)
            .map(|c| if c.is_control() { ' ' } else { c }),
    );
    out.push('\n');
}

// ---------------------------------------------------------------- OLE и VBA

/// Макросы и вложенные файлы из OLE-контейнера. Разбор чужого файла не
/// должен ронять проверку, поэтому паника разборщика гасится.
fn ole_text(data: &[u8], out: &mut String) {
    let found = std::panic::catch_unwind(|| {
        let mut out = String::new();
        let Ok(mut cf) = cfb::CompoundFile::open(Cursor::new(data)) else {
            return out;
        };
        let streams: Vec<_> = cf
            .walk()
            .filter(|e| e.is_stream())
            .take(MAX_OLE_STREAMS)
            .map(|e| (e.path().to_path_buf(), e.name().to_string()))
            .collect();
        for (path, name) in streams {
            let Ok(s) = cf.open_stream(&path) else {
                continue;
            };
            let mut d = Vec::new();
            if s.take(MAX_TEXT as u64).read_to_end(&mut d).is_err() {
                continue;
            }
            if name.ends_with("Ole10Native") {
                for n in package_names(&d) {
                    line(&mut out, "package", &n);
                }
            }
            if let Some(src) = vba_source(&d) {
                if out.len() + src.len() <= MAX_TEXT {
                    out.push_str(&src);
                    out.push('\n');
                }
            }
        }
        out
    });
    out.push_str(&found.unwrap_or_default());
}

/// Исходник модуля VBA из потока. Перед сжатым исходником лежит p-code
/// переменной длины; начало находим по первой строке любого модуля
/// (`Attribute VB_Name…`): восемь несжатых букв после байта флагов.
fn vba_source(d: &[u8]) -> Option<String> {
    const FIRST: &[u8] = b"\0Attribut";
    let at = d.windows(FIRST.len()).position(|w| w == FIRST)?;
    let start = at.checked_sub(3)?;
    (d[start] == 1).then(|| {
        String::from_utf8_lossy(&decompress(&d[start..]))
            // Перенос строки в VBA: « _» в конце
            .replace(" _\r\n", " ")
    })
}

/// Распаковка контейнера VBA (MS-OVBA 2.4.1). Битые данные — то, что
/// удалось распаковать.
fn decompress(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 1;
    while let Some(h) = d.get(pos..pos + 2) {
        let header = u16::from_le_bytes([h[0], h[1]]);
        if header & 0x7000 != 0x3000 || out.len() > MAX_TEXT {
            break;
        }
        let end = (pos + usize::from(header & 0x0fff) + 3).min(d.len());
        pos += 2;
        if header & 0x8000 == 0 {
            out.extend_from_slice(&d[pos..end]);
            pos = end;
            continue;
        }
        let chunk = out.len();
        while pos < end {
            let flags = d[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(d[pos]);
                    pos += 1;
                    continue;
                }
                let Some(t) = d.get(pos..pos + 2) else {
                    return out;
                };
                let token = u16::from_le_bytes([t[0], t[1]]);
                pos += 2;
                let written = out.len() - chunk;
                let mut bits = 4;
                while bits < 12 && 1usize << bits < written {
                    bits += 1;
                }
                let len = usize::from(token & (0xffff >> bits)) + 3;
                let back = usize::from(token >> (16 - bits)) + 1;
                if back > written {
                    return out;
                }
                for _ in 0..len {
                    out.push(out[out.len() - back]);
                }
            }
        }
    }
    out
}

/// Имена из вложенного файла («Пакет»): подпись, исходный путь.
fn package_names(d: &[u8]) -> Vec<String> {
    d.get(6..)
        .unwrap_or_default()
        .split(|&b| b == 0)
        .take(2)
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

// ------------------------------------------------------------ части OOXML

static RELATIONSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:\w+:)?Relationship\b[^>]*>").expect("regex"));
static FIELD_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<w:instrText\b[^>]*>([^<]*)|<w:fldSimple\b[^>]*\bw:instr\s*=\s*"([^"]*)"#)
        .expect("regex")
});
static DDE_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bdde(?:auto)?\b").expect("regex"));
static DDE_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:\w+:)?ddeLink\b[^>]*>").expect("regex"));
static FORMULA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:\w+:)?f\b[^>]*>([^<]+)").expect("regex"));

fn attr(tag: &str, name: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name).map(|i| i + from) {
        from = i + name.len();
        let before = lower[..i].chars().next_back();
        let rest = tag[from..].trim_start();
        if !before.is_some_and(char::is_whitespace) || !rest.starts_with('=') {
            continue;
        }
        let rest = rest[1..].trim_start();
        let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            continue;
        };
        return unescape(rest[1..].split(q).next().unwrap_or_default());
    }
    String::new()
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Внешние связи: шаблон или объект, который Office скачает сам.
fn rels_text(data: &[u8], out: &mut String) {
    let text = crate::script::decode(data);
    for m in RELATIONSHIP.find_iter(&text) {
        let tag = m.as_str();
        if !attr(tag, "targetmode").eq_ignore_ascii_case("external") {
            continue;
        }
        let target = attr(tag, "target");
        match attr(tag, "type").rsplit('/').next().unwrap_or_default() {
            "attachedTemplate" if !own_cloud(&target) => line(out, "template", &target),
            "oleObject" | "frame" | "externalLinkPath" => line(out, "object", &target),
            // Ссылки в тексте открывает человек, но не ms-msdt и подобные
            "hyperlink" => {}
            _ => line(out, "external", &target),
        }
    }
}

/// Шаблоны компаний лежат в SharePoint и OneDrive.
fn own_cloud(target: &str) -> bool {
    smoky_core::ioc::split_url(target).is_some_and(|(host, _)| {
        ["sharepoint.com", "live.net", "office.com", "microsoft.com"]
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
    })
}

fn xml_text(part: &str, data: &[u8], out: &mut String) {
    let macro_sheet = part.starts_with("xl/macrosheets/");
    let external = part.starts_with("xl/externallinks/");
    let workbook = part == "xl/workbook.xml";
    if !(macro_sheet || external || workbook || part.starts_with("word/")) {
        return;
    }
    let text = crate::script::decode(data);
    if part.starts_with("word/") {
        // Код поля Word режет на куски, иногда по букве
        let field: String = FIELD_TEXT
            .captures_iter(&text)
            .filter_map(|c| c.get(1).or_else(|| c.get(2)))
            .map(|m| m.as_str())
            .collect();
        if let Some(m) = DDE_FIELD.find(&field) {
            line(out, "dde", &unescape(&field[m.start()..]));
        }
    } else if external {
        for m in DDE_LINK.find_iter(&text) {
            let tag = m.as_str();
            line(
                out,
                "dde",
                &format!("{} {}", attr(tag, "ddeservice"), attr(tag, "ddetopic")),
            );
        }
    } else if workbook {
        if text.to_ascii_lowercase().contains("auto_open") {
            line(out, "xlm-auto", "");
        }
    } else {
        for c in FORMULA.captures_iter(&text).take(10_000) {
            if out.len() > MAX_TEXT {
                break;
            }
            line(out, "xlm", &unescape(&c[1]));
        }
    }
}

// -------------------------------------------------------------------- RTF

/// Встроенный объект, который RTF загружает сам при открытии.
fn rtf_text(data: &[u8], out: &mut String) {
    let has = |w: &[u8]| data.windows(w.len()).any(|x| x.eq_ignore_ascii_case(w));
    if has(b"\\objupdate") && has(b"\\objdata") {
        line(out, "rtf-autoload", "");
    }
}

// -------------------------------------------------------------------- PDF

fn find(d: &[u8], what: &[u8], from: usize) -> Option<usize> {
    d.get(from..)?
        .windows(what.len())
        .position(|w| w == what)
        .map(|i| i + from)
}

/// Словари и скрипты PDF: всё вне потоков и распакованные потоки, кроме
/// картинок и шрифтов. Имена раскодированы (`/J#53` → `/JS`).
fn pdf_text(data: &[u8]) -> String {
    let mut raw: Vec<u8> = Vec::new();
    let mut inflated = 0;
    let mut pos = 0;
    while pos < data.len() && raw.len() < MAX_TEXT {
        let Some(s) = find(data, b"stream", pos) else {
            raw.extend_from_slice(&data[pos..]);
            break;
        };
        raw.extend_from_slice(&data[pos..s]);
        let mut body = s + b"stream".len();
        if data.get(body) == Some(&b'\r') {
            body += 1;
        }
        if data.get(body) == Some(&b'\n') {
            body += 1;
        }
        let end = find(data, b"endstream", body).unwrap_or(data.len());
        let dict = &data[pos..s];
        // Словарь этого потока — от последнего `obj`
        let dict = match dict.windows(3).rposition(|w| w == b"obj") {
            Some(i) => &dict[i..],
            None => dict,
        };
        let has = |w: &[u8]| find(dict, w, 0).is_some();
        let picture = has(b"/Image") || has(b"/Length1") || has(b"/FontFile");
        if !picture && end - body <= MAX_STREAM && inflated < MAX_INFLATED {
            let mut plain = Vec::new();
            if has(b"/FlateDecode") || has(b"/Fl ") {
                let limit = (MAX_INFLATED - inflated).min(MAX_STREAM * 2) as u64;
                // Ошибка в конце потока не мешает: берём, что распаковалось
                let _ = flate2::read::ZlibDecoder::new(&data[body..end])
                    .take(limit)
                    .read_to_end(&mut plain);
            } else if !has(b"/Filter") {
                plain.extend_from_slice(&data[body..end]);
            }
            inflated += plain.len();
            raw.push(b'\n');
            raw.extend_from_slice(&plain);
        }
        raw.push(b'\n');
        pos = (end + b"endstream".len()).min(data.len());
    }
    raw.truncate(MAX_TEXT * 2);
    pdf_decode(&raw)
}

/// Имена `#xx`, шестнадцатеричные строки `<…>` у `/JS`, текст в UTF-16
/// (нулевые байты выбрасываются).
fn pdf_decode(raw: &[u8]) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            0 => {}
            b'#' => {
                if let (Some(a), Some(b)) = (
                    raw.get(i + 1).copied().and_then(hex),
                    raw.get(i + 2).copied().and_then(hex),
                ) {
                    out.push(a << 4 | b);
                    i += 3;
                    continue;
                }
                out.push(b'#');
            }
            b'<' if out.trim_ascii_end().ends_with(b"/JS") => {
                let end = raw[i..].iter().position(|&b| b == b'>').unwrap_or(0) + i;
                let digits: Vec<u8> = raw[i..end].iter().copied().filter_map(hex).collect();
                out.push(b'(');
                out.extend(
                    digits
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| p[0] << 4 | p[1])
                        .filter(|b| *b != 0),
                );
                out.push(b')');
                i = end + 1;
                continue;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn office() -> ScriptRules {
        smoky_core::Rules::builtin().office
    }

    fn pdf() -> ScriptRules {
        smoky_core::Rules::builtin().pdf
    }

    /// Контейнер MS-OVBA без копий: только буквы.
    fn compress(src: &[u8]) -> Vec<u8> {
        let mut out = vec![1];
        for chunk in src.chunks(3000) {
            let mut body = Vec::new();
            for g in chunk.chunks(8) {
                body.push(0);
                body.extend_from_slice(g);
            }
            out.extend_from_slice(&(0xb000u16 | (body.len() as u16 + 2 - 3)).to_le_bytes());
            out.extend(body);
        }
        out
    }

    fn ole(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut cf = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        cf.create_storage("/VBA").unwrap();
        for (name, d) in streams {
            cf.create_stream(name).unwrap().write_all(d).unwrap();
        }
        cf.into_inner().into_inner()
    }

    fn vba(src: &str) -> Vec<u8> {
        let mut d = b"p-code \x01 junk".to_vec();
        d.extend(compress(
            format!("Attribute VB_Name = \"ThisDocument\"\r\n{src}").as_bytes(),
        ));
        ole(&[("/VBA/ThisDocument", d)])
    }

    fn doc(data: &[u8]) -> Option<RuleMatch> {
        document_match(data, &office(), &pdf(), "")
    }

    #[test]
    fn decompresses_copy_tokens() {
        // Пример из MS-OVBA 3.2.2
        let d = [
            0x01, 0x2f, 0xb0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6a, 0x01, 0x38, 0x08, 0x61, 0x6b, 0x6c, 0x00,
            0x30, 0x6d, 0x6e, 0x6f, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7a, 0x00, 0x3c,
        ];
        assert_eq!(
            decompress(&d),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
        // Мусор не роняет разбор
        assert!(decompress(&[1, 0xff, 0xbf, 0xff, 0xff, 0xff]).is_empty());
        assert!(decompress(&[]).is_empty());
    }

    #[test]
    fn macros_need_a_combination() {
        let bad = vba(
            "Sub AutoOpen()\r\nSet s = CreateObject(\"WScr\" & \"ipt.Shell\")\r\ns.Run \"power\" & _\r\n\"shell -w hidden\"\r\nEnd Sub\r\n",
        );
        let m = doc(&bad).expect("match");
        assert_eq!(m.rule, "SMOKY_Office_Heuristics");
        assert!((50..80).contains(&m.score), "{}", m.score);
        for ok in [
            // Сам запускается, но ничего не запускает
            "Private Sub Workbook_Open()\r\nSheets(1).Activate\r\nEnd Sub\r\n",
            // Запускает программу, но только по кнопке
            "Sub Button1_Click()\r\nShell \"explorer.exe C:\\Reports\", 1\r\nEnd Sub\r\n",
            // Скачивает по кнопке
            "Sub Refresh()\r\nSet x = CreateObject(\"MSXML2.XMLHTTP\")\r\nEnd Sub\r\n",
        ] {
            assert!(doc(&vba(ok)).is_none(), "{ok}");
        }
        // Обрезанный и пустой OLE
        assert!(doc(&bad[..600]).is_none());
        assert!(doc(OLE_MAGIC).is_none());
    }

    #[test]
    fn embedded_program() {
        let native = |name: &str| {
            let mut d = vec![0, 1, 0, 0, 2, 0];
            d.extend(format!("{name}\0C:\\tmp\\{name}\0").as_bytes());
            ole(&[("/\u{1}Ole10Native", d)])
        };
        assert!(doc(&native("invoice.js")).is_some());
        assert!(doc(&native("таблица.xlsx")).is_none());
    }

    #[test]
    fn office_zip_parts() {
        let run = |parts: &[(&str, &str)]| {
            let mut z = OfficeZip::default();
            for (n, d) in parts {
                z.feed(n, d.as_bytes());
            }
            z.finish(&office())
        };
        let rel = |ty: &str, target: &str| {
            format!(
                r#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{ty}" Target="{target}" TargetMode="External"/></Relationships>"#
            )
        };
        let settings = "word/_rels/settings.xml.rels";
        let m = run(&[(
            &format!("mail.zip!a.docx!{settings}"),
            &rel("attachedTemplate", "http://203.0.113.5/t.dotm"),
        )]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].location, "mail.zip!a.docx");
        for (ty, ok) in [
            ("attachedTemplate", "file:///C:\\Users\\me\\Normal.dotm"),
            (
                "attachedTemplate",
                "https://firm.sharepoint.com/t/Letter.dotx",
            ),
            ("hyperlink", "http://example.com/x.html"),
            ("oleObject", "https://files.example.com/table.xlsx"),
            ("image", "https://example.com/logo.png"),
        ] {
            assert!(run(&[(settings, &rel(ty, ok))]).is_empty(), "{ty} {ok}");
        }
        let docrels = "word/_rels/document.xml.rels";
        assert!(!run(&[(
            docrels,
            &rel(
                "oleObject",
                "mhtml:http://evil.test/x.html!x-usc:http://evil.test/x.html"
            )
        )])
        .is_empty());
        assert!(!run(&[(
            docrels,
            &rel("oleObject", "https://evil.test/RDF842l.html!")
        )])
        .is_empty());

        // DDE, разрезанный на куски
        let dde = r#"<w:instrText>DDE</w:instrText><w:r/><w:instrText xml:space="preserve">AUTO c:\\windows\\system32\\cmd.exe &quot;/k calc.exe&quot;</w:instrText>"#;
        assert!(!run(&[("word/document.xml", dde)]).is_empty());
        let page = r#"<w:instrText>PAGE</w:instrText><w:t>cmd.exe dde</w:t>"#;
        assert!(run(&[("word/document.xml", page)]).is_empty());

        // Excel 4.0: и автозапуск, и запуск программы
        let sheet = ("xl/macrosheets/sheet1.xml", "<f>EXEC(\"cmd /c x\")</f>");
        let auto = (
            "xl/workbook.xml",
            "<definedName name=\"_xlnm.Auto_Open\">M!A1</definedName>",
        );
        assert!(!run(&[sheet, auto]).is_empty());
        assert!(run(&[auto]).is_empty());
    }

    #[test]
    fn rtf_autoloading_object() {
        assert!(doc(br"{\rtf1{\object\objocx\objupdate{\*\objdata 0105}}}").is_some());
        assert!(doc(br"{\rtf1{\object\objemb{\*\objdata 0105}}}").is_none());
    }

    #[test]
    fn pdf_actions() {
        let flate = |s: &str| {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
            e.write_all(s.as_bytes()).unwrap();
            e.finish().unwrap()
        };
        let launch = b"%PDF-1.7\n1 0 obj<</OpenAction<</S/L#61unch/Win<</F(cmd.exe)/P(/c start x)>>>>>>endobj";
        let m = doc(launch).expect("launch");
        assert_eq!(m.rule, "SMOKY_PDF_Heuristics");

        // Спрятано в сжатом потоке объектов
        let mut packed = b"%PDF-1.7\n5 0 obj<</Type/ObjStm/Filter/FlateDecode>>stream\r\n".to_vec();
        packed.extend(flate(
            "<</OpenAction<</S/JavaScript/JS(this.exportDataObject({cName:\"a.docm\", nLaunch: 2}))>>>>",
        ));
        packed.extend(b"\nendstream endobj");
        assert!(doc(&packed).is_some());

        for ok in [
            // Печать при открытии и обычные формы
            &b"%PDF-1.4\n1 0 obj<</OpenAction<</S/JavaScript/JS(this.print(true);)>>>>endobj"[..],
            b"%PDF-1.4\n1 0 obj<</OpenAction[3 0 R/Fit]>>endobj",
            b"%PDF-1.4\n1 0 obj<</Names<</EmbeddedFiles 2 0 R>>/F(report.xml)>>endobj",
            b"%PDF-1.4\nstream",
        ] {
            assert!(doc(ok).is_none(), "{}", String::from_utf8_lossy(ok));
        }
    }

    #[test]
    fn pdf_hex_javascript() {
        let hex: String = "\u{feff}eval(unescape('%41'))"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .map(|b| format!("{b:02X}"))
            .collect();
        let t = pdf_text(format!("%PDF-1.4\n<</JS <{hex}>>>").as_bytes());
        assert!(t.contains("eval(unescape('%41'))"), "{t}");
    }
}
