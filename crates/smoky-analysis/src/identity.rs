//! Программы под чужим именем (T1036): запущенные и из автозапуска.
//!
//! - **Выдаёт себя за Microsoft.** В сведениях о файле указана Microsoft,
//!   а подписи нет. Эти сведения вредонос копирует из настоящего файла,
//!   подпись скопировать нельзя.
//! - **Переименованная утилита.** `powershell.exe` под именем
//!   `update.exe`: подпись настоящая, но правила по имени её не видят.
//!
//! Чужая доверенная подпись при «Microsoft» в сведениях — не находка: так
//! производители оборудования поставляют утилиты Windows.

use crate::checks::{autorun_exes, mitre};
use crate::{winpath, FileInspector};
use serde::Serialize;
use smoky_core::snapshot::{SystemSnapshot, VersionInfo};
use smoky_core::{Finding, Rules, Severity};
use std::collections::BTreeMap;

pub const CAT: &str = "False Identity";

/// Программы для запуска скриптов, которых нет в списках LOLBin: их тоже
/// носят с собой под другим именем (AutoIt — любимец загрузчиков).
const ALSO_WATCHED: [&str; 2] = ["autoit3.exe", "powershell_ise.exe"];

#[derive(Serialize)]
struct Item {
    path: String,
    /// Что написано в сведениях о файле.
    claims: String,
    signature: String,
    seen_as: Vec<String>,
}

/// Имя без `.mui` и расширения, в нижнем регистре.
fn stem(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    let lower = lower.strip_suffix(".mui").unwrap_or(&lower);
    lower.rsplit_once('.').map_or(lower, |(s, _)| s).to_string()
}

fn claims_microsoft(v: &VersionInfo) -> bool {
    let company = v.company.trim().to_lowercase();
    company == "microsoft" || company.starts_with("microsoft corp")
}

/// Выдаёт себя за часть самой Windows.
fn claims_windows(v: &VersionInfo) -> bool {
    let product = v.product.to_lowercase();
    product.contains("windows") && product.contains("operating system")
}

/// Настоящее имя утилиты, если файл переименован. «cmd - Copy.exe» и
/// «AutoIt3_x64.exe» — не маскировка: имя видно.
fn renamed<'a>(v: &'a VersionInfo, file: &str, rules: &Rules) -> Option<&'a str> {
    let original = stem(&v.original_name);
    let exe = format!("{original}.exe");
    let p = &rules.processes;
    let watched = p.lolbins.contains(&exe)
        || p.high_risk_lolbins.contains(&exe)
        || p.prefetch_watch.contains(&exe)
        || ALSO_WATCHED.contains(&exe.as_str());
    (watched && !stem(file).contains(&original)).then_some(v.original_name.as_str())
}

pub fn check(snapshot: &SystemSnapshot, rules: &Rules, files: &dyn FileInspector) -> Vec<Finding> {
    let env = &snapshot.env;
    // Путь в нижнем регистре → путь и где встретился
    let mut seen: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut add = |path: &str, source: String| {
        let list = &mut seen
            .entry(path.to_lowercase())
            .or_insert_with(|| (path.to_string(), Vec::new()))
            .1;
        if !list.contains(&source) {
            list.push(source);
        }
    };
    for p in &snapshot.processes {
        if let Some(exe) = p.exe.as_deref().filter(|e| !e.is_empty()) {
            if !rules.processes.user_whitelist.contains(&p.base_name()) {
                add(exe, format!("process {}", p.name));
            }
        }
    }
    for (source, entry, exe) in autorun_exes(snapshot) {
        add(&exe, format!("{source} {entry}"));
    }
    for i in &snapshot.persistence.startup {
        if i.extension == ".exe" {
            add(
                &format!(r"{}\{}", i.folder, i.name),
                format!("Startup folder {}", i.name),
            );
        }
    }

    let (mut fake, mut doubtful, mut unsigned) = (Vec::new(), Vec::new(), Vec::new());
    let (mut hidden, mut moved) = (Vec::new(), Vec::new());
    for (path, seen_as) in seen.into_values() {
        let Some(v) = files.version(&path) else {
            continue;
        };
        let file = path.rsplit('\\').next().unwrap_or(&path);
        let original = renamed(&v, file, rules);
        let microsoft = claims_microsoft(&v);
        if original.is_none() && !microsoft {
            continue;
        }
        let sig = files.signature(&path);
        let protected =
            winpath::is_protected_install_dir(&path, &env.system_root, &env.program_files);
        let item = |claims: String| Item {
            path: path.clone(),
            claims,
            signature: if sig.signer.is_empty() {
                sig.status.clone()
            } else {
                sig.signer.clone()
            },
            seen_as: seen_as.clone(),
        };
        if sig.trusted {
            if let Some(original) = original {
                let list = if protected { &mut moved } else { &mut hidden };
                list.push(item(original.to_string()));
            }
        } else if microsoft {
            let list = if winpath::is_in_system_dirs(&path, &env.system_root) {
                // У файлов самой Windows подпись есть всегда
                &mut doubtful
            } else if protected {
                &mut unsigned
            } else if claims_windows(&v) {
                &mut fake
            } else {
                &mut doubtful
            };
            list.push(item(format!("{}, {}", v.company.trim(), v.product.trim())));
        }
    }

    let mut out = Vec::new();
    for (items, severity, message, id) in [
        (
            &fake,
            Severity::Alert,
            "Unsigned programs pretend to be part of Windows",
            "T1036.005",
        ),
        (
            &hidden,
            Severity::Alert,
            "System utilities run under another name",
            "T1036.003",
        ),
        (
            &doubtful,
            Severity::Warn,
            "Programs say they are from Microsoft but aren't signed",
            "T1036.005",
        ),
        (
            &moved,
            Severity::Warn,
            "Renamed system utilities in protected folders",
            "T1036.003",
        ),
        (
            &unsigned,
            Severity::Info,
            "Unsigned Microsoft programs in Program Files",
            "T1036.005",
        ),
    ] {
        if !items.is_empty() {
            out.push(
                Finding::new(CAT, severity, format!("{message} ({})", items.len()))
                    .with_mitre(mitre(&[id]))
                    .with_data(items),
            );
        }
    }
    if out.is_empty() {
        out.push(Finding::new(
            CAT,
            Severity::Info,
            "No running or autostart programs under a false name",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{EnvPaths, ProcessInfo, SignatureInfo};

    /// Файл в тесте: сведения о версии и подписант (пусто — нет подписи).
    struct One(VersionInfo, &'static str);
    impl FileInspector for One {
        fn signature(&self, _: &str) -> SignatureInfo {
            SignatureInfo {
                status: if self.1.is_empty() {
                    "NotSigned"
                } else {
                    "Valid"
                }
                .into(),
                signer: self.1.into(),
                trusted: !self.1.is_empty(),
                ..Default::default()
            }
        }
        fn sha256(&self, _: &str) -> Option<String> {
            None
        }
        fn version(&self, _: &str) -> Option<VersionInfo> {
            Some(self.0.clone())
        }
    }

    const MS: &str = "CN=Microsoft Windows";
    const WINDOWS: &str = "Microsoft® Windows® Operating System";

    fn run(
        path: &str,
        company: &str,
        product: &str,
        original: &str,
        signer: &'static str,
    ) -> Severity {
        let snapshot = SystemSnapshot {
            env: EnvPaths {
                system_root: r"C:\Windows".into(),
                program_files: r"C:\Program Files".into(),
                temp_roots: vec![],
            },
            processes: vec![ProcessInfo {
                pid: 10,
                ppid: None,
                name: path.rsplit('\\').next().unwrap().into(),
                exe: Some(path.into()),
                cmdline: String::new(),
                owner: None,
                start_time: 0,
            }],
            ..Default::default()
        };
        let v = VersionInfo {
            company: company.into(),
            product: product.into(),
            original_name: original.into(),
        };
        let f = check(&snapshot, &Rules::builtin(), &One(v, signer));
        assert_eq!(f.len(), 1);
        f[0].severity
    }

    #[test]
    fn unsigned_microsoft_claims() {
        use Severity::*;
        let ms = "Microsoft Corporation";
        for (path, company, product, signer, want) in [
            (
                r"C:\Users\u\AppData\Roaming\host.exe",
                ms,
                WINDOWS,
                "",
                Alert,
            ),
            (r"C:\Users\u\tool.exe", ms, "Some Tool", "", Warn),
            (r"C:\Windows\System32\x.exe", ms, WINDOWS, "", Warn),
            (r"C:\Program Files\Kit\x.exe", ms, WINDOWS, "", Info),
            (r"C:\Users\u\x.exe", ms, WINDOWS, MS, Info),
            // Производитель оборудования со своей подписью
            (r"D:\amd\devcon.exe", ms, WINDOWS, "CN=AMD", Info),
            (r"C:\Users\u\x.exe", "Someone", "App", "", Info),
        ] {
            assert_eq!(run(path, company, product, "x.exe", signer), want, "{path}");
        }
    }

    #[test]
    fn renamed_utilities() {
        use Severity::*;
        let ms = "Microsoft Corporation";
        for (path, original, signer, want) in [
            (r"C:\Users\u\update.exe", "PowerShell.EXE", MS, Alert),
            (r"C:\Users\u\update.exe", "Cmd.Exe.MUI", MS, Alert),
            (r"C:\Users\u\update.exe", "pwsh.dll", MS, Alert),
            (r"C:\Users\u\a.exe", "AutoIt3.exe", "CN=AutoIt", Alert),
            (r"C:\Program Files\App\run.exe", "MSHTA.EXE.MUI", MS, Warn),
            (r"C:\Windows\System32\cmd.exe", "Cmd.Exe.MUI", MS, Info),
            (
                r"D:\tools\AutoIt3_x64.exe",
                "AutoIt3.exe",
                "CN=AutoIt",
                Info,
            ),
            // Переименована не утилита для запуска команд
            (r"C:\Users\u\n.exe", "NOTEPAD.EXE.MUI", MS, Info),
        ] {
            assert_eq!(
                run(path, ms, WINDOWS, original, signer),
                want,
                "{path} {original}"
            );
        }
    }
}
