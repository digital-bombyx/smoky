//! Анализ снимка системы. Порт `Analysis.ps1` из IRScout.
//!
//! Анализ — чистые функции над `SystemSnapshot`: никаких обращений к
//! системе, кроме проверки подписи и хэша файла, которые приходят
//! снаружи через [`FileInspector`]. Поэтому тесты идут на любой ОС.

pub mod ai_bait;
pub mod autostart;
pub mod baseline;
pub mod browser;
pub mod checks;
pub mod coverage;
pub mod defense;
pub mod fim;
pub mod identity;
pub mod ioc;
pub mod kernel;
pub mod known_samples;
pub mod lures;
pub mod process;
pub mod settings;
pub mod sideload;
pub mod sigma;
pub mod urlhaus;
pub mod usb;
pub mod winpath;

use smoky_core::snapshot::{SignatureInfo, SystemSnapshot, VersionInfo};
use smoky_core::{Finding, Rules};

/// Доступ к файлам, нужный анализу: подпись и SHA-256.
pub trait FileInspector {
    fn signature(&self, path: &str) -> SignatureInfo;
    fn sha256(&self, path: &str) -> Option<String>;
    /// Файл есть на диске. По умолчанию — через проверку подписи;
    /// реализации переопределяют дешёвой проверкой без WinVerifyTrust.
    fn exists(&self, path: &str) -> bool {
        self.signature(path).status != "FileNotFound"
    }
    /// Сведения о версии (автор, продукт, исходное имя). По умолчанию — нет.
    fn version(&self, _path: &str) -> Option<VersionInfo> {
        None
    }
    /// Пометка «скачано из интернета». По умолчанию — нет.
    fn zone(&self, _path: &str) -> Option<smoky_core::motw::ZoneInfo> {
        None
    }
}

/// Все проверки, перенесённые на текущий момент.
pub fn analyze(
    snapshot: &SystemSnapshot,
    rules: &Rules,
    files: &dyn FileInspector,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(process::correlate(snapshot, rules, files));
    findings.extend(checks::dns(snapshot, rules));
    findings.extend(checks::pipes(snapshot, rules));
    findings.extend(checks::prefetch(snapshot, rules));
    findings.extend(checks::tasks_services_autoruns(snapshot, rules, files));
    findings.extend(checks::autorun_targets(snapshot, rules, files));
    findings.extend(autostart::commands(snapshot, rules));
    findings.extend(autostart::points(snapshot, files));
    findings.extend(checks::winlogon(snapshot));
    findings.extend(checks::ifeo(snapshot, rules));
    findings.extend(checks::startup_profiles_com(snapshot, rules));
    findings.extend(checks::downloaded_autostart(snapshot));
    findings.extend(usb::removable(snapshot, rules));
    findings.extend(defense::wmi(snapshot, rules));
    findings.extend(defense::bits(snapshot, rules));
    findings.extend(defense::defender(snapshot, rules, files));
    findings.extend(defense::events(snapshot));
    findings.extend(defense::config(snapshot, rules));
    findings.extend(kernel::check(snapshot));
    findings.extend(settings::hosts(snapshot, rules));
    findings.extend(settings::registry(snapshot));
    findings.extend(settings::windows_update(snapshot));
    findings.extend(browser::extensions(snapshot));
    findings.extend(browser::credential_access(snapshot));
    findings.extend(sideload::check(snapshot, files));
    findings.extend(identity::check(snapshot, rules, files));
    findings.extend(lures::check(snapshot));
    findings.extend(ai_bait::instructions_to_ai(snapshot, rules));
    findings.push(coverage::report(snapshot));
    findings
}
