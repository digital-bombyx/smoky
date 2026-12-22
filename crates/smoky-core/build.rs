//! Встраивает правила сообщества из `rules/community/` (YARA и Sigma):
//! список файлов собирается при сборке, новые файлы подхватываются сами.
//! И кодирует `rules/default.toml` (см. `src/hidden.rs`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn files(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn list(name: &str, files: &[PathBuf]) -> String {
    let mut s = format!("pub const {name}: &[(&str, &str)] = &[\n");
    for f in files {
        println!("cargo:rerun-if-changed={}", f.display());
        let file = f.file_name().unwrap().to_string_lossy();
        let _ = writeln!(
            s,
            "    ({file:?}, include_str!({:?})),",
            f.display().to_string()
        );
    }
    s.push_str("];\n");
    s
}

/// Ключ XOR, как `smoky_core::hidden::KEY`.
const KEY: &[u8] = b"smoky-signatures-are-not-malware";

/// `rules/default.toml` в exe лежит закодированным: см. `src/hidden.rs`.
fn encode_default_rules(out_dir: &Path) {
    let src = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../rules/default.toml");
    println!("cargo:rerun-if-changed={}", src.display());
    let mut data = std::fs::read(&src).unwrap();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
    std::fs::write(out_dir.join("default.toml.bin"), data).unwrap();
}

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    encode_default_rules(&out_dir);
    let root =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../rules/community");
    let fp = root.join("false-positives.toml");
    println!("cargo:rerun-if-changed={}", fp.display());
    let mut code = list("YARA", &files(&root.join("yara"), &["yar", "yara"]));
    code.push_str(&list(
        "SIGMA",
        &files(&root.join("sigma"), &["yml", "yaml"]),
    ));
    std::fs::write(out_dir.join("community.rs"), code).unwrap();
}
