//! Находки сканирования. Аналог `Add-Finding` из IRScout.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

/// Уровень находки. Порядок важен: `Info < Warn < Alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Warn,
    Alert,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Alert => "ALERT",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Одна находка: что нашли, насколько серьёзно, какие техники MITRE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub time: DateTime<Local>,
    pub category: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<String>,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub data: serde_json::Value,
}

impl Finding {
    pub fn new(
        category: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            time: Local::now(),
            category: category.into(),
            severity,
            message: message.into(),
            mitre: Vec::new(),
            data: serde_json::Value::Null,
        }
    }

    pub fn with_mitre(mut self, mitre: Vec<String>) -> Self {
        self.mitre = mitre;
        self
    }

    pub fn with_data(mut self, data: impl Serialize) -> Self {
        self.data = serde_json::to_value(data).unwrap_or(serde_json::Value::Null);
        self
    }
}

/// Сведения о машине для шапки отчёта.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    pub computer_name: String,
    pub os: String,
    pub domain: String,
    pub current_user: String,
    pub uptime_secs: u64,
    pub is_admin: bool,
}

/// Итог сканирования.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub smoky_version: String,
    pub started: DateTime<Local>,
    pub finished: DateTime<Local>,
    pub system: SystemInfo,
    pub findings: Vec<Finding>,
    /// Что проверяли (для проверки файлов): файлы и папки.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
}

impl Report {
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// Код выхода как в IRScout: 0 — чисто, 1 — есть WARN, 2 — есть ALERT.
    pub fn exit_code(&self) -> i32 {
        match self.findings.iter().map(|f| f.severity).max() {
            Some(Severity::Alert) => 2,
            Some(Severity::Warn) => 1,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_exit_code() {
        assert!(Severity::Info < Severity::Warn && Severity::Warn < Severity::Alert);
        let mut r = Report {
            smoky_version: "t".into(),
            started: Local::now(),
            finished: Local::now(),
            system: SystemInfo::default(),
            findings: vec![],
            targets: Vec::new(),
        };
        assert_eq!(r.exit_code(), 0);
        r.findings.push(Finding::new("c", Severity::Info, "m"));
        assert_eq!(r.exit_code(), 0);
        r.findings.push(Finding::new("c", Severity::Warn, "m"));
        assert_eq!(r.exit_code(), 1);
        r.findings.push(Finding::new("c", Severity::Alert, "m"));
        assert_eq!(r.exit_code(), 2);
    }

    #[test]
    fn severity_serializes_uppercase() {
        assert_eq!(serde_json::to_string(&Severity::Warn).unwrap(), "\"WARN\"");
    }
}
