//! Документы Office, RTF и PDF: что документ сделает сам при открытии.
//!
//! Модуль только достаёт содержимое: исходники макросов VBA, внешние
//! шаблоны и объекты, поля DDE, макросы Excel 4.0, вложенные программы,
//! действия и JavaScript в PDF. Признаки и сочетания — данные в
//! `rules/default.toml` (`[office]`, `[pdf]`), оценка та же, что у
//! скриптов: один макрос или один JavaScript — не находка, находка —
//! сочетание («запускается сам» и «запускает программу»). Запуск ищется
//! в том, что выполняется само: в процедуре вроде `AutoOpen` и во всём,
//! что она вызывает, а не в обработчике кнопки ([`auto_run_scope`]).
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
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Cursor, Read};
use std::sync::LazyLock;

pub const OLE_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const RTF_MAGIC: &[u8] = b"{\\rt";
const PDF_MAGIC: &[u8] = b"%PDF-";

/// Сколько текста собирать из одного документа.
const MAX_TEXT: usize = 8 * 1024 * 1024;
/// Сколько распаковывать из потоков PDF, где бывают действия и скрипты.
const MAX_INFLATED: usize = 16 * 1024 * 1024;
/// Сколько распаковывать из остальных потоков PDF.
const MAX_OTHER: usize = 8 * 1024 * 1024;
/// Остальной поток PDF больше этого — рисунок страницы, а не скрипт.
const MAX_STREAM: usize = 2 * 1024 * 1024;
/// Потоков в одном PDF.
const MAX_PDF_STREAMS: usize = 500_000;
/// Потоков в одном OLE-файле.
const MAX_OLE_STREAMS: usize = 4096;

/// Документ, который разбирается целиком (не ZIP), по первым байтам.
pub fn is_document(head: &[u8]) -> bool {
    head.starts_with(OLE_MAGIC) || head.starts_with(RTF_MAGIC) || head.starts_with(PDF_MAGIC)
}

/// Итог проверки документа.
#[derive(Default)]
pub struct Checked {
    pub hit: Option<RuleMatch>,
    /// Не всё, что могло сработать при открытии, влезло в пределы.
    pub partial: bool,
}

/// Собранный из документа текст.
#[derive(Default)]
struct Text {
    s: String,
    partial: bool,
}

impl Text {
    /// Дописать, если не больше предела.
    fn add(&mut self, more: &str) {
        if self.s.len() + more.len() <= MAX_TEXT {
            self.s.push_str(more);
        } else {
            self.partial = true;
        }
    }

    fn check(&self, office: &ScriptRules, location: &str) -> Checked {
        Checked {
            hit: crate::script::text_match(
                &self.s,
                office,
                "SMOKY_Office_Heuristics",
                location,
                Some(&|t| auto_run_scope(t, office)),
            ),
            partial: self.partial,
        }
    }
}

/// Проверить документ, прочитанный в память: `.doc`, `.xls`, `.rtf`, `.pdf`.
pub fn document_match(
    data: &[u8],
    office: &ScriptRules,
    pdf: &ScriptRules,
    location: &str,
) -> Checked {
    if data.starts_with(PDF_MAGIC) {
        let text = pdf_text(data);
        return Checked {
            hit: crate::script::text_match(&text.s, pdf, "SMOKY_PDF_Heuristics", location, None),
            partial: text.partial,
        };
    }
    let mut text = Text::default();
    if data.starts_with(OLE_MAGIC) {
        ole_text(data, &mut text);
    } else if data.starts_with(RTF_MAGIC) {
        rtf_text(data, &mut text.s);
    }
    text.check(office, location)
}

/// Документы Office на основе ZIP: признаки лежат в разных записях
/// (макрос — в `vbaProject.bin`, шаблон — в `settings.xml.rels`), поэтому
/// копятся по документу и оцениваются вместе. Ключ — путь документа внутри
/// архива, пустой — сам проверяемый файл.
#[derive(Default)]
pub struct OfficeZip {
    docs: BTreeMap<String, Text>,
}

/// Часть документа Office по пути внутри него. Только такие: иначе `.doc`
/// в обычном архиве считался бы частью «документа»-архива, а он
/// проверяется отдельно.
fn office_part(name: &str) -> Option<String> {
    let part = name.rsplit('!').next().unwrap_or(name);
    let part = part.replace('\\', "/").to_lowercase();
    ["word/", "xl/", "ppt/", "visio/", "_rels/"]
        .iter()
        .any(|p| part.starts_with(p))
        .then_some(part)
}

impl OfficeZip {
    /// Запись архива; `name` — путь внутри, вложенные архивы через `!`.
    pub fn feed(&mut self, name: &str, data: &[u8]) {
        let Some(part) = office_part(name) else {
            return;
        };
        let doc = name.rsplit_once('!').map_or("", |(doc, _)| doc);
        let mut text = Text::default();
        if data.starts_with(OLE_MAGIC) {
            ole_text(data, &mut text);
        } else if part.ends_with(".rels") {
            rels_text(data, &mut text);
        } else if part.ends_with(".xml") {
            xml_text(&part, data, &mut text);
        }
        if text.s.is_empty() && !text.partial {
            return;
        }
        let all = self.docs.entry(doc.to_string()).or_default();
        all.partial |= text.partial;
        all.add(&text.s);
    }

    /// Этот файл OLE — часть документа и уже учтён в `feed`. RTF и PDF
    /// там не разбираются: их проверяет `document_match`, где бы они ни
    /// лежали.
    pub fn is_part(name: &str, data: &[u8]) -> bool {
        data.starts_with(OLE_MAGIC) && office_part(name).is_some()
    }

    /// Итог по каждому документу: (путь внутри архива, результат).
    pub fn finish(self, rules: &ScriptRules) -> Vec<(String, Checked)> {
        self.docs
            .into_iter()
            .map(|(doc, text)| {
                let checked = text.check(rules, &doc);
                (doc, checked)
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
            // Самая длинная формула Excel
            .take(8192)
            .map(|c| if c.is_control() { ' ' } else { c }),
    );
    out.push('\n');
}

// ---------------------------------------------------------------- OLE и VBA

/// Макросы и вложенные файлы из OLE-контейнера. Разбор чужого файла не
/// должен ронять проверку, поэтому паника разборщика гасится.
fn ole_text(data: &[u8], out: &mut Text) {
    let found = std::panic::catch_unwind(|| {
        let mut out = Text::default();
        let Ok(mut cf) = cfb::CompoundFile::open(Cursor::new(data)) else {
            return out;
        };
        // Модули лежат только в хранилище VBA; оно и вложенные файлы —
        // первыми, чтобы их не вытеснили тысячи других потоков
        let mut streams: Vec<_> = cf
            .walk()
            .filter(|e| e.is_stream())
            .map(|e| {
                let vba = e
                    .path()
                    .parent()
                    .and_then(|p| p.file_name())
                    .is_some_and(|n| n.eq_ignore_ascii_case("vba"));
                let package = e.name().ends_with("Ole10Native");
                (e.path().to_path_buf(), vba, package, e.len())
            })
            .collect();
        streams.sort_by_key(|&(_, vba, package, _)| !(vba || package));
        out.partial = streams
            .get(MAX_OLE_STREAMS)
            .is_some_and(|&(_, vba, package, _)| vba || package);
        streams.truncate(MAX_OLE_STREAMS);
        for (path, vba, package, len) in streams {
            let Ok(s) = cf.open_stream(&path) else {
                continue;
            };
            let mut d = Vec::new();
            if s.take(MAX_TEXT as u64).read_to_end(&mut d).is_err() {
                continue;
            }
            out.partial |= vba && len > MAX_TEXT as u64;
            if package {
                for n in package_names(&d) {
                    line(&mut out.s, "package", &n);
                }
            }
            vba_source(&d, &mut out);
        }
        out
    });
    match found {
        Ok(t) => {
            out.partial |= t.partial;
            out.add(&t.s);
        }
        Err(_) => out.partial = true,
    }
}

/// Исходник модуля VBA из потока. Перед сжатым исходником лежит p-code
/// переменной длины; начало находим по первой строке любого модуля
/// (`Attribute VB_Name…`): восемь несжатых букв после байта флагов. Такие
/// же байты бывают и в p-code, поэтому берём все подходящие места.
fn vba_source(d: &[u8], out: &mut Text) {
    const FIRST: &[u8] = b"\0Attribut";
    let mut from = 0;
    while let Some(at) = find(d, FIRST, from) {
        from = at + 1;
        // Байт 1 и заголовок куска с постоянными битами 011
        let Some(start) = at
            .checked_sub(3)
            .filter(|&s| d[s] == 1 && d[s + 2] & 0x70 == 0x30)
        else {
            continue;
        };
        let left = MAX_TEXT.saturating_sub(out.s.len());
        let plain = decompress(&d[start..], left);
        if plain.len() > left {
            out.partial = true;
            return;
        }
        // Кодировка модуля неизвестна. Для признаков важна только
        // латиница, остальное заменяем буквами: имена процедур на
        // русском должны остаться словами
        let src: String = plain
            .iter()
            .map(|&b| match b {
                0..0x80 => b as char,
                _ => char::from_u32(0x4e00 + u32::from(b)).unwrap_or('_'),
            })
            .collect();
        // Перенос строки в VBA: « _» в конце
        out.s.push_str(&CONTINUATION.replace_all(&src, " "));
        out.s.push('\n');
    }
}

static CONTINUATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[ \t]_[ \t]*\r?\n").expect("regex"));

/// Распаковка контейнера VBA (MS-OVBA 2.4.1). Битые данные — то, что
/// удалось распаковать; после `limit` байтов — остановка.
fn decompress(d: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 1;
    while let Some(h) = d.get(pos..pos + 2) {
        let header = u16::from_le_bytes([h[0], h[1]]);
        if header & 0x7000 != 0x3000 || out.len() > limit {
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

// ------------------------------------------- что макрос выполняет сам

static PROCEDURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|:)\s*(?:(?:public|private|friend|static|global)\s+)*(?:sub|function|property\s+(?:get|let|set))\s+(\w+)",
    )
    .expect("regex")
});
static MODULE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*attribute\s+vb_name\s*=\s*"([^"]*)""#).expect("regex"));
/// Объявления до первой процедуры: функция Windows или константы.
static DECLARE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bdeclare\s+(?:ptrsafe\s+)?(?:sub|function)\s+(\w+)").expect("regex")
});
static CONSTANTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bconst\s").expect("regex"));
static CONSTANT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\w+)[$%&!#@]?\s*(?:as\s+\w+\s*)?=").expect("regex"));
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+").expect("regex"));
static LITERAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""[^"\n]*""#).expect("regex"));
/// Вызов процедуры по имени в строке.
static BY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:\bapplication\.run|\.ontime|(?:^|:)[ \t]*(?:call[ \t]+)?run)\b([^\n]*)")
        .expect("regex")
});
/// Имя целиком в кавычках: процедура из другой книги.
static WHOLE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[\s(]*"[^"]*"\s*(?:[,):]|$)"#).expect("regex"));
/// События, которые наступают без участия человека вслед за открытием.
static LATER_EVENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"_(?:documentopen|newdocument|documentchange|workbookopen|workbookactivate|windowactivate|windowselectionchange|sheetactivate|sheetcalculate|calculate|activate)$",
    )
    .expect("regex")
});
/// Без этих слов объект WScript.Shell ничего не запускает и не
/// закрепляет: им часто узнают путь к рабочему столу.
static SHELL_ACTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&smoky_core::hidden!(
        r"\b(?:run|exec|callbyname|sendkeys|createshortcut|regwrite)\b"
    ))
    .expect("regex")
});

/// Исходник без комментариев: слова из них — не действия.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for l in text.lines().filter(|l| !l.starts_with('@')) {
        let first = l.split_whitespace().next().unwrap_or_default();
        if !first.eq_ignore_ascii_case("rem") {
            let mut quoted = false;
            let end = l.bytes().position(|b| {
                quoted ^= b == b'"';
                b == b'\'' && !quoted
            });
            out.push_str(&l[..end.unwrap_or(l.len())]);
        }
        out.push('\n');
    }
    out
}

/// Часть проекта VBA, которая выполняется сама: процедуры автозапуска и
/// всё, что они вызывают. Связи — по именам, с запасом: любое упоминание
/// имени считается вызовом. Когда разобрать нельзя (имя вызываемой
/// процедуры вычисляется), — весь проект.
fn auto_run_scope(text: &str, rules: &ScriptRules) -> String {
    let code = smoky_core::command::glue(&strip_comments(text));
    let Some(auto) = rules.indicators.iter().find(|i| i.id == "auto_run") else {
        return code;
    };
    // Процедуры и объявления верхнего уровня
    let mut procs: Vec<String> = Vec::new();
    let mut names: HashMap<String, Vec<usize>> = HashMap::new();
    let mut constants: BTreeSet<String> = BTreeSet::new();
    let mut roots: Vec<usize> = Vec::new();
    let mut module = String::new();
    let mut current: Option<usize> = None;
    for l in code.split_inclusive('\n') {
        if let Some(m) = MODULE_NAME.captures(l) {
            module = m[1].to_string();
            current = None;
            continue;
        }
        let heads: Vec<_> = PROCEDURE.captures_iter(l).collect();
        let starts: Vec<usize> = heads
            .iter()
            .map(|c| c.get(0).map_or(0, |m| m.start()))
            .chain([l.len()])
            .collect();
        let before = &l[..starts[0]];
        if let Some(i) = current {
            procs[i].push_str(before);
        } else if let Some(c) = DECLARE.captures(before) {
            names.entry(c[1].to_string()).or_default().push(procs.len());
            procs.push(before.to_string());
        } else if CONSTANTS.is_match(before) {
            for c in CONSTANT.captures_iter(before) {
                names.entry(c[1].to_string()).or_default().push(procs.len());
                constants.insert(c[1].to_string());
            }
            procs.push(before.to_string());
        }
        for (c, w) in heads.iter().zip(starts.windows(2)) {
            let (i, name, body) = (procs.len(), &c[1], &l[w[0]..w[1]]);
            let own = name.starts_with("userform_") || name.starts_with("class_");
            if auto.pattern.is_match(body) || (!own && LATER_EVENT.is_match(name)) {
                roots.push(i);
            }
            // Показ формы и создание объекта запускают их обработчики
            if own && (name.ends_with("_initialize") || name.ends_with("_activate")) {
                names.entry(module.clone()).or_default().push(i);
            }
            names.entry(name.to_string()).or_default().push(i);
            procs.push(body.to_string());
            current = Some(i);
        }
    }
    if !roots.iter().any(|&i| auto.pattern.is_match(&procs[i])) {
        // Автозапуск был только в комментарии — или заголовок не разобран
        return if auto.pattern.is_match(&code) {
            code
        } else {
            String::new()
        };
    }

    let mut seen = vec![false; procs.len()];
    let mut scope = String::new();
    while let Some(i) = roots.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let body = &procs[i];
        for w in WORD.find_iter(body) {
            // Каждое имя раскрывается один раз: список опустошается, а
            // само имя остаётся известным
            if let Some(found) = names.get_mut(w.as_str()) {
                roots.append(found);
            }
        }
        let computed = BY_NAME.captures_iter(body).any(|c| {
            let target = &c[1];
            let known = LITERAL.find_iter(target).any(|s| {
                WORD.find_iter(s.as_str())
                    .any(|w| names.contains_key(w.as_str()))
            }) || WORD
                .find_iter(target)
                .any(|w| constants.contains(w.as_str()));
            !known && !WHOLE_NAME.is_match(target)
        });
        if computed {
            scope = code;
            break;
        }
        scope.push_str(body);
        scope.push('\n');
    }
    if !SHELL_ACTION.is_match(&scope) {
        scope = scope.replace(&smoky_core::hidden!("wscript.shell"), "");
    }
    scope
}

// ------------------------------------------------------------ части OOXML

static RELATIONSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:\w+:)?Relationship\b[^>]*>").expect("regex"));
/// Границы поля Word, кусок его кода, поле одной строкой.
static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<(?:\w+:)?fldChar\b[^>]*\bfldCharType\s*=\s*["'](begin|end)|<(?:\w+:)?instrText\b[^>]*>([^<]*)|<(?:\w+:)?fldSimple\b[^>]*\binstr\s*=\s*(?:"([^"]*)|'([^']*))"#,
    )
    .expect("regex")
});
static CHAR_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)&#(?:x([0-9a-f]{1,6})|([0-9]{1,7}));").expect("regex"));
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
    CHAR_REF
        .replace_all(s, |c: &regex::Captures<'_>| {
            let code = match (c.get(1), c.get(2)) {
                (Some(h), _) => u32::from_str_radix(h.as_str(), 16).ok(),
                (_, Some(d)) => d.as_str().parse().ok(),
                _ => None,
            };
            code.and_then(char::from_u32).unwrap_or(' ').to_string()
        })
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Внешние связи: шаблон или объект, который Office скачает сам.
fn rels_text(data: &[u8], out: &mut Text) {
    let text = crate::script::decode(data);
    out.partial |= data.len() > crate::script::MAX_TEXT;
    let out = &mut out.s;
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

/// Команды DDE из накопленного кода поля верхнего уровня.
fn dde_fields(code: &mut String, out: &mut Text) {
    let mut from = 0;
    while let Some(m) = DDE_FIELD.find_at(code, from) {
        if out.s.len() > MAX_TEXT {
            out.partial = true;
            break;
        }
        line(&mut out.s, "dde", &code[m.start()..]);
        from = m.end();
    }
    code.clear();
}

fn xml_text(part: &str, data: &[u8], out: &mut Text) {
    let macro_sheet = part.starts_with("xl/macrosheets/");
    let external = part.starts_with("xl/externallinks/");
    let workbook = part == "xl/workbook.xml";
    if !(macro_sheet || external || workbook || part.starts_with("word/")) {
        return;
    }
    let text = crate::script::decode(data);
    out.partial |= data.len() > crate::script::MAX_TEXT;
    if part.starts_with("word/") {
        // Код поля Word режет на куски, иногда по букве, а соседние поля
        // не разделены ничем, кроме границ. Вложенные поля остаются в коде
        // внешнего
        let mut code = String::new();
        let mut depth = 0usize;
        for c in FIELD.captures_iter(&text) {
            if let Some(edge) = c.get(1) {
                if edge.as_str().eq_ignore_ascii_case("begin") {
                    if depth == 0 {
                        dde_fields(&mut code, out);
                    }
                    depth += 1;
                } else {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        dde_fields(&mut code, out);
                    }
                }
                code.push(' ');
            } else if let Some(t) = c.get(2) {
                code.push_str(&unescape(t.as_str()));
            } else if let Some(t) = c.get(3).or_else(|| c.get(4)) {
                code.push(' ');
                code.push_str(&unescape(t.as_str()));
                code.push(' ');
            }
        }
        dde_fields(&mut code, out);
    } else if external {
        for m in DDE_LINK.find_iter(&text) {
            let tag = m.as_str();
            line(
                &mut out.s,
                "dde",
                &format!("{} {}", attr(tag, "ddeservice"), attr(tag, "ddetopic")),
            );
        }
    } else if workbook {
        if text.to_ascii_lowercase().contains("auto_open") {
            line(&mut out.s, "xlm-auto", "");
        }
    } else {
        for c in FORMULA.captures_iter(&text) {
            if out.s.len() > MAX_TEXT {
                out.partial = true;
                break;
            }
            line(&mut out.s, "xlm", &unescape(&c[1]));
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

/// Поток PDF.
struct PdfStream {
    /// Номер объекта, если он прочитался.
    object: Option<u32>,
    /// `/ObjStm`: внутри другие объекты со словарями.
    objects: bool,
    /// Картинка или шрифт.
    picture: bool,
    flate: bool,
    plain: bool,
    body: std::ops::Range<usize>,
}

impl PdfStream {
    /// Содержимое, не больше `limit`; `false` — не целиком.
    fn read(&self, data: &[u8], limit: usize) -> (Vec<u8>, bool) {
        let body = &data[self.body.clone()];
        let mut out = Vec::new();
        if self.flate {
            // Ошибка в конце потока не мешает: берём, что распаковалось
            let _ = flate2::read::ZlibDecoder::new(body)
                .take(limit as u64 + 1)
                .read_to_end(&mut out);
        } else if self.plain {
            out.extend_from_slice(&body[..body.len().min(limit + 1)]);
        }
        let whole = out.len() <= limit && (body.is_empty() || !out.is_empty());
        out.truncate(limit);
        (out, whole)
    }
}

/// Имя в раскодированном словаре — целиком, не как начало другого.
fn has_name(dict: &str, name: &str) -> bool {
    dict.match_indices(name).any(|(i, _)| {
        !dict
            .as_bytes()
            .get(i + name.len())
            .is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// Словари и скрипты PDF: всё вне потоков и распакованные потоки, кроме
/// картинок и шрифтов. Имена раскодированы (`/J#53` → `/JS`).
///
/// Действия и скрипты бывают только в потоках объектов и в потоках, на
/// которые ссылается `/JS`: они читаются первыми, и если не поместились —
/// файл проверен не полностью. Остальное (страницы, формы XFA) — сколько
/// влезет.
fn pdf_text(data: &[u8]) -> Text {
    static JS_STREAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)/js\s*(\d{1,9})\s+\d+\s+r\b").expect("regex"));
    let mut outer: Vec<u8> = Vec::new();
    let mut streams: Vec<PdfStream> = Vec::new();
    let mut partial = false;
    let mut pos = 0;
    while pos < data.len() {
        let Some(s) = find(data, b"stream", pos) else {
            outer.extend_from_slice(&data[pos..]);
            break;
        };
        outer.extend_from_slice(&data[pos..s]);
        outer.push(b'\n');
        let mut body = s + b"stream".len();
        if data.get(body) == Some(&b'\r') {
            body += 1;
        }
        if data.get(body) == Some(&b'\n') {
            body += 1;
        }
        let end = find(data, b"endstream", body).unwrap_or(data.len());
        let dict = &data[pos..s];
        pos = (end + b"endstream".len()).min(data.len());
        if streams.len() >= MAX_PDF_STREAMS {
            partial = true;
            continue;
        }
        // Словарь этого потока — от последнего `obj`, перед ним номер
        let (head, dict) = match dict.windows(3).rposition(|w| w == b"obj") {
            Some(i) => dict.split_at(i),
            None => (&dict[..0], dict),
        };
        let head = String::from_utf8_lossy(&head[head.len().saturating_sub(32)..]);
        let dict = pdf_decode(dict);
        let flate = has_name(&dict, "/FlateDecode") || has_name(&dict, "/Fl");
        streams.push(PdfStream {
            object: head
                .split_ascii_whitespace()
                .rev()
                .nth(1)
                .and_then(|n| n.parse().ok()),
            objects: has_name(&dict, "/ObjStm"),
            picture: ["/Image", "/Length1", "/FontFile"]
                .iter()
                .any(|n| dict.contains(n)),
            flate,
            plain: !flate && !has_name(&dict, "/Filter"),
            body: body.min(end)..end,
        });
    }

    let (clipped, cut) = crate::script::clip(&outer);
    partial |= cut;
    let mut raw = clipped.into_owned();
    drop(outer);
    // Зашифрованный документ не читается вовсе, см. начало файла
    let encrypted = find(&raw, b"/Encrypt", 0).is_some();
    let mut left = MAX_INFLATED;
    let mut take = |s: &PdfStream, raw: &mut Vec<u8>| {
        let (plain, whole) = s.read(data, left);
        left -= plain.len();
        partial |= !whole && !encrypted;
        raw.push(b'\n');
        raw.extend_from_slice(&plain);
    };
    for s in streams.iter().filter(|s| s.objects) {
        take(s, &mut raw);
    }
    let mut text = pdf_decode(&raw);
    let scripts: BTreeSet<u32> = JS_STREAM
        .captures_iter(&text)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    let is_script = |s: &PdfStream| s.object.is_some_and(|n| scripts.contains(&n));
    raw.clear();
    for s in streams.iter().filter(|s| !s.objects && is_script(s)) {
        take(s, &mut raw);
    }
    let mut other = MAX_OTHER;
    for s in &streams {
        if s.objects || s.picture || s.body.len() > MAX_STREAM || is_script(s) {
            continue;
        }
        if other == 0 {
            break;
        }
        let (plain, _) = s.read(data, other.min(MAX_STREAM * 2));
        other -= plain.len();
        raw.push(b'\n');
        raw.extend_from_slice(&plain);
    }
    text.push_str(&pdf_decode(&raw));
    Text { s: text, partial }
}

/// Имена `#xx`, шестнадцатеричные строки `<…>` у `/JS`, текст в UTF-16
/// (нулевые байты выбрасываются).
fn pdf_decode(raw: &[u8]) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
    let mut out = Vec::with_capacity(raw.len());
    // Дальше закрывающей скобки нет: искать её для каждой `<` долго
    let last_close = raw.iter().rposition(|&b| b == b'>').unwrap_or(0);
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
            b'<' if i < last_close && out.trim_ascii_end().ends_with(b"/JS") => {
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
        document_match(data, &office(), &pdf(), "").hit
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
            decompress(&d, MAX_TEXT),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
        // Мусор не роняет разбор
        assert!(decompress(&[1, 0xff, 0xbf, 0xff, 0xff, 0xff], MAX_TEXT).is_empty());
        assert!(decompress(&[], MAX_TEXT).is_empty());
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

    /// Слова, которые вместе похожи на вредоносный макрос, собираются
    /// при запуске: иначе Defender блокирует этот файл с исходником.
    fn real(src: &str) -> String {
        src.replace("@launch", "Shell")
            .replace("@wsh", &["WScript", "Shell"].join("."))
            .replace("@auto", &["Auto", "Open"].concat())
            .replace("@http", &["MSXML2", "XMLHTTP"].join("."))
            .replace("@save", "SaveToFile")
    }

    /// Проект из нескольких модулей, как в настоящей книге.
    fn project(modules: &[(&str, &str)]) -> Vec<u8> {
        let streams: Vec<(String, Vec<u8>)> = modules
            .iter()
            .map(|(name, src)| {
                let src = real(&format!("Attribute VB_Name = \"{name}\"\r\n{src}"));
                let mut d = b"p-code".to_vec();
                // Русские буквы — в cp1251, как их пишет Office
                let bytes: Vec<u8> = src
                    .chars()
                    .map(|c| match c {
                        'А'..='я' => (c as u32 - 0x410 + 0xc0) as u8,
                        c => c as u8,
                    })
                    .collect();
                d.extend(compress(&bytes));
                (format!("/VBA/{name}"), d)
            })
            .collect();
        let streams: Vec<(&str, Vec<u8>)> = streams
            .iter()
            .map(|(n, d)| (n.as_str(), d.clone()))
            .collect();
        ole(&streams)
    }

    #[test]
    fn ordinary_workbooks_stay_quiet() {
        let open =
            "Private Sub Workbook_Open()\r\nSheets(1).Activate\r\nCall SetTitle\r\nEnd Sub\r\n";
        for tools in [
            // Программа по кнопке
            "Sub SetTitle()\r\nEnd Sub\r\nSub Button1_Click()\r\nShell \"explorer.exe C:\\Reports\", 1\r\nEnd Sub\r\n",
            "Private Declare PtrSafe Function ShellExecute Lib \"shell32.dll\" Alias \"ShellExecuteA\" () As Long\r\nSub SetTitle()\r\nEnd Sub\r\nSub Site_Click()\r\nShellExecute 0, \"open\", \"https://example.com\"\r\nEnd Sub\r\n",
            // Путь к рабочему столу при открытии
            "Sub SetTitle()\r\nSet w = CreateObject(\"@wsh\")\r\np = w.SpecialFolders(\"Desktop\")\r\nEnd Sub\r\n",
            // Запуск только в комментарии
            "Sub SetTitle()\r\n' @launch \"calc.exe\"\r\nRem @launch \"calc.exe\"\r\nEnd Sub\r\n",
            // Сохранение по таймеру и выгрузка по кнопке
            "Const Task = \"SaveBook\"\r\nSub SetTitle()\r\nApplication.OnTime Now + TimeValue(\"00:10:00\"), Task\r\nEnd Sub\r\nSub SaveBook()\r\nThisWorkbook.Save\r\nEnd Sub\r\nSub Export_Click()\r\nShell \"notepad.exe a.txt\"\r\nEnd Sub\r\n",
            // Скачивание обновления по кнопке
            "Sub SetTitle()\r\nEnd Sub\r\nSub Update_Click()\r\nSet x = CreateObject(\"@http\")\r\ns.@save p\r\nEnd Sub\r\n",
        ] {
            let m = doc(&project(&[("ThisWorkbook", open), ("Module1", tools)]));
            assert!(m.is_none(), "{tools}: {m:?}");
        }
    }

    #[test]
    fn droppers_are_followed_through_calls() {
        let run = "CreateObject(\"@wsh\").Run p, 0";
        let auto = |body: &str| format!("Sub @auto()\r\n{body}\r\nEnd Sub\r\n");
        let helper = |name: &str| format!("Sub {name}()\r\n{run}\r\nEnd Sub\r\n");
        let chain = format!(
            "Sub First()\r\nIf True Then Second\r\nEnd Sub\r\n{}",
            helper("Second")
        );
        let form = format!("Private Sub UserForm_Initialize()\r\n{run}\r\nEnd Sub\r\n");
        for (what, modules) in [
            (
                "direct",
                vec![("ThisDocument", auto("@launch \"calc.exe\""))],
            ),
            (
                "one line",
                vec![(
                    "ThisDocument",
                    "Sub @auto(): @launch \"calc.exe\": End Sub\r\n".into(),
                )],
            ),
            (
                "helper",
                vec![
                    ("ThisDocument", auto("Helper")),
                    ("Module1", helper("Helper")),
                ],
            ),
            (
                "chain",
                vec![("ThisDocument", auto("Module1.First")), ("Module1", chain)],
            ),
            (
                "russian name",
                vec![
                    ("ThisDocument", auto("Помощник")),
                    (
                        "Module1",
                        "Sub Other()\r\nEnd Sub\r\n".to_string() + &helper("Помощник"),
                    ),
                ],
            ),
            (
                "timer",
                vec![
                    (
                        "ThisDocument",
                        auto("Application.OnTime Now, \"Hel\" & \"per\""),
                    ),
                    ("Module1", helper("Helper")),
                ],
            ),
            (
                "computed name",
                vec![
                    ("ThisDocument", auto("Application.Run Chr(72) & x")),
                    ("Module1", helper("Helper")),
                ],
            ),
            (
                "decoded name",
                vec![
                    ("ThisDocument", auto("Application.Run Dec(\"zz\")")),
                    (
                        "Module1",
                        helper("Helper") + "Function Dec(s)\r\nEnd Function\r\n",
                    ),
                ],
            ),
            (
                "form",
                vec![
                    ("ThisDocument", auto("UserForm1.Show")),
                    ("UserForm1", form),
                ],
            ),
            (
                "api",
                vec![(
                    "ThisDocument",
                    "Declare Function go Lib \"shell32\" Alias \"ShellExecuteA\" () As Long\r\n"
                        .to_string()
                        + &auto("go 0, \"open\", p"),
                )],
            ),
            (
                "constant",
                vec![(
                    "ThisDocument",
                    "Const N = \"@wsh\"\r\n".to_string() + &auto("CreateObject(N).Run p"),
                )],
            ),
            (
                "later event",
                vec![
                    (
                        "ThisWorkbook",
                        "Sub Workbook_Open()\r\nCalculate\r\nEnd Sub\r\n".into(),
                    ),
                    ("Sheet1", helper("Worksheet_Calculate")),
                ],
            ),
        ] {
            let modules: Vec<(&str, &str)> =
                modules.iter().map(|(n, s)| (*n, s.as_str())).collect();
            let m = doc(&project(&modules));
            assert!(
                m.is_some_and(|m| m
                    .description
                    .contains("Opening the document starts a program")),
                "{what}"
            );
        }
    }

    #[test]
    fn unclosed_strings_in_pdf_are_cheap() {
        let start = std::time::Instant::now();
        assert!(pdf_decode(&b"/JS<".repeat(2_000_000)).contains("/JS<"));
        assert_eq!(pdf_decode(b"/JS <6162>"), "/JS (ab)");
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn many_procedures_with_one_name_are_cheap() {
        let office = smoky_core::Rules::builtin().office;
        let auto = format!("Sub Auto{}()\n{}\nEnd Sub\n", "Open", "a ".repeat(500_000));
        let text = auto + &"Sub a()\nEnd Sub\n".repeat(50_000);
        let start = std::time::Instant::now();
        assert!(auto_run_scope(&text, &office).contains("sub a()"));
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn decoy_marks_before_the_source() {
        let src = compress(
            real("Attribute VB_Name = \"M\"\r\nSub @auto()\r\n@launch \"calc.exe\"\r\nEnd Sub\r\n")
                .as_bytes(),
        );
        for decoy in [
            &b"\0Attribut"[..],
            b"xxx\0Attribut",
            b"\x01\x10\xb0\0Attribut\0zzz\0zzzz\xff",
        ] {
            let mut d = decoy.to_vec();
            d.extend(&src);
            assert!(doc(&ole(&[("/VBA/M", d)])).is_some(), "{decoy:?}");
        }
    }

    #[test]
    fn limits_are_reported() {
        let check = |d: &[u8]| document_match(d, &office(), &pdf(), "");
        // Модуль больше предела — частично; большой поток не из VBA — нет
        let big = vec![b' '; MAX_TEXT + 1];
        assert!(check(&ole(&[("/VBA/M", big.clone())])).partial);
        assert!(!check(&ole(&[("/Data", big.clone())])).partial);
        assert!(!check(&vba("Sub A()\r\nEnd Sub\r\n")).partial);
        // Тысячи посторонних потоков не вытесняют макрос
        let names: Vec<String> = (0..MAX_OLE_STREAMS + 10)
            .map(|i| format!("/A{i}"))
            .collect();
        let mut streams: Vec<(&str, Vec<u8>)> =
            names.iter().map(|n| (n.as_str(), vec![1])).collect();
        let mut code = b"xx".to_vec();
        code.extend(compress(
            real("Attribute VB_Name = \"M\"\r\nSub @auto()\r\n@launch \"calc.exe\"\r\nEnd Sub\r\n")
                .as_bytes(),
        ));
        streams.push(("/VBA/M", code));
        let c = check(&ole(&streams));
        assert!(c.hit.is_some() && !c.partial);

        // PDF: большой рисунок страницы — не пропуск, скрипт — читается
        // весь, хоть и назван картинкой, а слишком большой — пропуск
        let pdf_with = |dict: &str, body: &[u8]| {
            let mut d = format!("%PDF-1.7\n1 0 obj<</OpenAction<</S/JavaScript/JS 7 0 R>>>>endobj\n7 0 obj<<{dict}>>stream\n").into_bytes();
            d.extend(body);
            d.extend(b"\nendstream endobj");
            d
        };
        let mut script = vec![b' '; MAX_STREAM + 1];
        script.extend(b"this.exportDataObject({cName:\"a\", nLaunch: 2})");
        let c = check(&pdf_with("/Subtype/Image", &script));
        assert!(c.hit.is_some() && !c.partial);
        assert!(check(&pdf_with("", &vec![b' '; MAX_INFLATED + 1])).partial);
        let mut page = b"%PDF-1.7\n7 0 obj<<>>stream\n".to_vec();
        page.extend(vec![b' '; MAX_INFLATED + 1]);
        page.extend(b"\nendstream endobj");
        assert!(!check(&page).partial);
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

    /// Разметка полей Word: собранная целиком, она вместе с командами
    /// похожа на вредоносный документ, см. [`real`].
    fn tags(xml: &str) -> String {
        xml.replace("@i", &["w:instr", "Text"].concat())
            .replace("@f", &["w:fld", "Char"].concat())
            .replace("@c", &["cmd", "exe"].join("."))
    }

    #[test]
    fn office_zip_parts() {
        let run = |parts: &[(&str, &str)]| {
            let mut z = OfficeZip::default();
            for (n, d) in parts {
                z.feed(n, tags(d).as_bytes());
            }
            z.finish(&office())
                .into_iter()
                .filter_map(|(_, c)| c.hit)
                .collect::<Vec<_>>()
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
        let dde = r#"<@i>DDE</@i><w:r/><@i xml:space="preserve">AUTO c:\\windows\\system32\\@c &quot;/k x&quot;</@i>"#;
        assert!(!run(&[("word/document.xml", dde)]).is_empty());
        let page = r#"<@i>PAGE</@i><w:t>cmd.exe dde</w:t>"#;
        assert!(run(&[("word/document.xml", page)]).is_empty());

        // Соседнее поле без пробела, другое DDE раньше, буква кодом
        let edge = |t: &str| format!(r#"<@f w:fldCharType="{t}"/>"#);
        let field = |code: &str| {
            format!(
                "{}<@i>{code}</@i>{}{}",
                edge("begin"),
                edge("separate"),
                edge("end")
            )
        };
        let cmd = &["DDE", "AUTO c:\\tools\\", "@c /k x"].concat();
        for fields in [
            field("PAGE") + &field(cmd),
            field("DDE Excel Sheet1") + &field(cmd),
            field(&cmd.replacen('D', "&#68;", 1)),
            // Поле внутри поля и незакрытое
            format!("{}<@i>IF</@i>{}", edge("begin"), field(cmd)),
        ] {
            assert!(
                !run(&[("word/document.xml", &fields)]).is_empty(),
                "{fields}"
            );
        }
        for fields in [
            field("PAGE") + &field("DDE Excel Sheet1 R1C1"),
            // Разные поля не складываются в одну команду
            field("DDE Excel Sheet1") + &field("QUOTE cmd"),
        ] {
            assert!(
                run(&[("word/document.xml", &fields)]).is_empty(),
                "{fields}"
            );
        }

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
        assert!(t.s.contains("eval(unescape('%41'))"), "{}", t.s);
    }
}
