//! Отчёт о покрытии: что триаж реально проверил, а что — частично или
//! без доступа. «Находок нет» без прав администратора значит меньше, чем
//! с ними, и пользователь должен это видеть. Идея — C.U.R.E (статус и
//! уровень доказательств у каждого источника), реализация своя.

use serde::Serialize;
use smoky_core::snapshot::{source, SystemSnapshot};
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
    // Пустой список сам по себе не ошибка: о сбое говорит отметка коллектора
    let read = |name, source, note| {
        if s.is_unread(name) {
            src(source, Failed, note)
        } else {
            src(source, Checked, "")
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
        read(
            source::NETWORK,
            "Network connections",
            "the connection table could not be read",
        ),
        need_admin(
            "Autorun (Run/RunOnce)",
            "only the current user's keys; other signed-in users need administrator rights",
        ),
        match (s.tasks.is_empty(), admin) {
            (true, false) => src("Scheduled tasks", NoAccess, "needs administrator rights"),
            (true, true) => src("Scheduled tasks", Failed, "no tasks were read"),
            _ => src("Scheduled tasks", Checked, ""),
        },
        if s.services.is_empty() {
            src("Services", Failed, "no services were read")
        } else {
            src("Services", Checked, "")
        },
        read(
            source::DNS,
            "DNS cache",
            "the DNS client service or WMI didn't answer",
        ),
        match (s.prefetch.is_empty(), admin) {
            (true, false) => src("Prefetch", NoAccess, "needs administrator rights"),
            (true, true) => src(
                "Prefetch",
                Partial,
                "empty: Prefetch may be disabled (SSD, Windows Server)",
            ),
            _ => src("Prefetch", Checked, ""),
        },
        read(
            source::PIPES,
            "Named pipes",
            "the list of pipes could not be read",
        ),
        read(
            source::WMI,
            "WMI subscriptions",
            "WMI didn't return all subscriptions",
        ),
        read(
            source::PS_HISTORY,
            "PowerShell history",
            "the history file could not be read",
        ),
        if s.is_unread(source::BITS) {
            src("BITS jobs", Failed, "the BITS service didn't answer")
        } else {
            need_admin(
                "BITS jobs",
                "only the current user's jobs; other users' jobs need administrator rights",
            )
        },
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
        match (&s.hosts, s.hosts_truncated) {
            (None, _) => src("Hosts file", Failed, "the file could not be read"),
            (Some(_), true) => src(
                "Hosts file",
                Partial,
                "the file is too long: only its first 500,000 entries were checked",
            ),
            (Some(_), false) => src("Hosts file", Checked, ""),
        },
        match (&s.registry, s.is_unread(source::REGISTRY)) {
            (None, _) => src(
                "System settings (policies, UAC, file associations)",
                Failed,
                "the registry could not be read",
            ),
            (Some(_), true) => src(
                "System settings (policies, UAC, file associations)",
                Partial,
                "some registry keys could not be opened",
            ),
            (Some(_), false) => src(
                "System settings (policies, UAC, file associations)",
                Checked,
                "",
            ),
        },
        match &s.windows_update {
            None => src("Windows Update", Failed, "the update agent didn't answer"),
            Some(w) if !w.searched => src(
                "Windows Update",
                Failed,
                "the search for missing updates didn't finish",
            ),
            Some(w) if w.last_search.is_none() => src(
                "Windows Update",
                Partial,
                "Windows has no record of a successful update check",
            ),
            Some(_) => src("Windows Update", Checked, ""),
        },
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
    use smoky_core::snapshot::{DefenderStatus, ProcessInfo, WindowsUpdateStatus};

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
        s.hosts = Some(Vec::new());
        s.registry = Some(Vec::new());
        s.windows_update = Some(WindowsUpdateStatus {
            searched: true,
            last_search: Some(chrono::Local::now()),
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
        assert!(f.message.starts_with("Checked 20 of 20"), "{}", f.message);
        let mut s = snap(true);
        s.services.clear();
        assert!(report(&s).message.contains("failed"));
    }

    #[test]
    fn unread_sources_are_not_checked() {
        let status = |s: &SystemSnapshot, name: &str| {
            let list = sources(s);
            let found = list.iter().find(|x| x.source.starts_with(name));
            found.unwrap().status
        };
        let ok = snap(true);
        let mut bad = snap(true);
        for (mark, name) in [
            (source::NETWORK, "Network"),
            (source::DNS, "DNS"),
            (source::PIPES, "Named pipes"),
            (source::WMI, "WMI"),
            (source::PS_HISTORY, "PowerShell history"),
            (source::BITS, "BITS"),
        ] {
            // Пустой список без отметки — проверено, ничего нет
            assert_eq!(status(&ok, name), Status::Checked, "{name}");
            bad.unread.push(mark.into());
            assert_eq!(status(&bad, name), Status::Failed, "{name}");
        }
        assert_eq!(status(&ok, "Hosts"), Status::Checked);
        assert_eq!(status(&ok, "System settings"), Status::Checked);
        assert_eq!(status(&ok, "Windows Update"), Status::Checked);
        bad.unread.push(source::REGISTRY.into());
        assert_eq!(status(&bad, "System settings"), Status::Partial);
        bad.hosts_truncated = true;
        assert_eq!(status(&bad, "Hosts"), Status::Partial);
        bad.hosts = None;
        assert_eq!(status(&bad, "Hosts"), Status::Failed);
        bad.windows_update.as_mut().unwrap().last_search = None;
        assert_eq!(status(&bad, "Windows Update"), Status::Partial);
        bad.windows_update.as_mut().unwrap().searched = false;
        assert_eq!(status(&bad, "Windows Update"), Status::Failed);
        bad.windows_update = None;
        assert_eq!(status(&bad, "Windows Update"), Status::Failed);
        // Без прав BITS отдаёт только свои задания
        assert_eq!(status(&snap(false), "BITS"), Status::Partial);
    }
}
