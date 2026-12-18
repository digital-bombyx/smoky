//! Отчёт о покрытии: что триаж реально проверил, а что — частично или
//! без доступа. «Находок нет» без прав администратора значит меньше, чем
//! с ними, и пользователь должен это видеть. Идея — C.U.R.E (статус и
//! уровень доказательств у каждого источника), реализация своя.

use serde::Serialize;
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Severity};

pub const CAT: &str = "Coverage";

/// Состояние источника.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Проверено полностью.
    Checked,
    /// Проверено, но не всё (например, только текущий пользователь).
    Partial,
    /// Нет доступа: нужны права администратора.
    NoAccess,
    /// Данных нет там, где их не может не быть: сбор не сработал.
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Source {
    pub source: &'static str,
    pub status: Status,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub note: &'static str,
}

/// Состояние каждого источника снимка.
pub fn sources(s: &SystemSnapshot) -> Vec<Source> {
    use Status::*;
    let admin = s.is_admin;
    let src = |source, status, note| Source {
        source,
        status,
        note,
    };
    let need_admin = |source, note| {
        if admin {
            src(source, Checked, "")
        } else {
            src(source, Partial, note)
        }
    };
    vec![
        if s.processes.is_empty() {
            src("Processes", Failed, "the process list is empty")
        } else {
            need_admin(
                "Processes",
                "paths and command lines of system and other users' processes are hidden without administrator rights",
            )
        },
        src("Network connections", Checked, ""),
        need_admin(
            "Autorun (Run/RunOnce)",
            "only the current user's keys; other signed-in users need administrator rights",
        ),
        if s.tasks.is_empty() {
            src("Scheduled tasks", Failed, "no tasks were read")
        } else {
            src("Scheduled tasks", Checked, "")
        },
        if s.services.is_empty() {
            src("Services", Failed, "no services were read")
        } else {
            src("Services", Checked, "")
        },
        src("DNS cache", Checked, ""),
        match (s.prefetch.is_empty(), admin) {
            (true, false) => src("Prefetch", NoAccess, "needs administrator rights"),
            (true, true) => src(
                "Prefetch",
                Partial,
                "empty: Prefetch may be disabled (SSD, Windows Server)",
            ),
            _ => src("Prefetch", Checked, ""),
        },
        src("Named pipes", Checked, ""),
        src("WMI subscriptions", Checked, ""),
        src("BITS jobs", Checked, ""),
        match &s.events {
            Some(_) => src("Security event log (24 h)", Checked, ""),
            None => src(
                "Security event log (24 h)",
                NoAccess,
                "needs administrator rights",
            ),
        },
        match (&s.defense.defender, &s.defense.exclusions) {
            (None, _) => src(
                "Microsoft Defender",
                Failed,
                "status not available (another antivirus or WMI error)",
            ),
            (Some(_), None) => src(
                "Microsoft Defender",
                Partial,
                "exclusions are only visible with administrator rights",
            ),
            (Some(_), Some(_)) => src("Microsoft Defender", Checked, ""),
        },
        if s.drivers.is_empty() {
            src("Loaded drivers", Failed, "the driver list is empty")
        } else if s.drivers.iter().any(|d| d.sha256.is_empty()) {
            src(
                "Loaded drivers",
                Partial,
                "some driver files could not be read for hashing",
            )
        } else {
            src("Loaded drivers", Checked, "")
        },
        if s.removable.iter().any(|d| !d.error.is_empty()) {
            src(
                "Removable drives",
                Partial,
                "some drives could not be read (no media or no access)",
            )
        } else {
            src("Removable drives", Checked, "")
        },
        need_admin(
            "Browser extensions",
            "only profiles this user can read; other users' profiles need administrator rights",
        ),
        need_admin(
            "DLLs loaded into processes",
            "only this user's processes; system and other users' processes need administrator rights",
        ),
    ]
}

/// Одна сводная находка INFO: сколько источников проверено, что
/// частично или без доступа.
pub fn report(s: &SystemSnapshot) -> Finding {
    let list = sources(s);
    let count = |st| list.iter().filter(|x| x.status == st).count();
    let (ok, partial, denied, failed) = (
        count(Status::Checked),
        count(Status::Partial),
        count(Status::NoAccess),
        count(Status::Failed),
    );
    let mut msg = format!("Checked {ok} of {} sources", list.len());
    if partial + denied + failed > 0 {
        let mut parts = Vec::new();
        if partial > 0 {
            parts.push(format!("{partial} partially"));
        }
        if denied > 0 {
            parts.push(format!("{denied} without access"));
        }
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        msg.push_str(&format!(" ({})", parts.join(", ")));
        if !s.is_admin {
            msg.push_str(": run the check as administrator for full coverage");
        }
    }
    Finding::new(CAT, Severity::Info, msg).with_data(&list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::{DefenderStatus, ProcessInfo};

    fn snap(admin: bool) -> SystemSnapshot {
        let mut s = SystemSnapshot {
            is_admin: admin,
            ..Default::default()
        };
        s.processes.push(ProcessInfo::default());
        s.tasks.push(Default::default());
        s.services.push(Default::default());
        s.defense.defender = Some(DefenderStatus::default());
        s.drivers.push(smoky_core::snapshot::DriverInfo {
            sha256: "a".repeat(64),
            ..Default::default()
        });
        s
    }

    #[test]
    fn without_admin_shows_gaps() {
        let f = report(&snap(false));
        assert_eq!(f.severity, Severity::Info);
        assert!(f.message.contains("without access"), "{}", f.message);
        assert!(f.message.contains("as administrator"));
        let list = sources(&snap(false));
        let ev = list
            .iter()
            .find(|x| x.source.starts_with("Security"))
            .unwrap();
        assert_eq!(ev.status, Status::NoAccess);
    }

    #[test]
    fn admin_with_data_is_mostly_full() {
        let mut s = snap(true);
        s.events = Some(Vec::new());
        s.prefetch.push(smoky_core::snapshot::PrefetchEntry {
            name: "A.PF".into(),
            exe_name: "A.EXE".into(),
            last_write: chrono::Local::now(),
            size_bytes: 1,
        });
        s.defense.exclusions = Some(Default::default());
        let f = report(&s);
        assert!(f.message.starts_with("Checked 16 of 16"), "{}", f.message);
        let mut s = snap(true);
        s.services.clear();
        assert!(report(&s).message.contains("failed"));
    }
}
