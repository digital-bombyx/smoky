//! Процессы (аналог `Get-IRProcessData`).

use smoky_core::snapshot::ProcessInfo;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

/// Склеить argv обратно в командную строку; аргументы с пробелами — в кавычках.
pub fn join_cmdline<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> String {
    args.iter()
        .map(|a| {
            let s = a.as_ref().to_string_lossy();
            if s.contains(' ') && !s.starts_with('"') {
                format!("\"{s}\"")
            } else {
                s.into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Все процессы + PID smoky и его родителя (их анализ пропускает).
pub fn collect() -> (Vec<ProcessInfo>, u32, Option<u32>) {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );
    let users = Users::new_with_refreshed_list();

    let processes = sys
        .processes()
        .values()
        .map(|p| ProcessInfo {
            pid: p.pid().as_u32(),
            ppid: p.parent().map(|pp| pp.as_u32()),
            name: p.name().to_string_lossy().into_owned(),
            exe: p
                .exe()
                .map(|e| e.display().to_string())
                .filter(|e| !e.is_empty()),
            cmdline: smoky_core::redact::command_line(&join_cmdline(p.cmd())),
            owner: p
                .user_id()
                .and_then(|uid| users.get_user_by_id(uid))
                .map(|u| u.name().to_string()),
            start_time: p.start_time(),
        })
        .collect();

    let self_pid = std::process::id();
    let parent_pid = sys
        .process(sysinfo::Pid::from_u32(self_pid))
        .and_then(|p| p.parent())
        .map(|p| p.as_u32());

    (processes, self_pid, parent_pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_quotes_spaces() {
        assert_eq!(
            join_cmdline(&["C:\\Program Files\\a.exe", "-x"]),
            "\"C:\\Program Files\\a.exe\" -x"
        );
    }

    #[test]
    fn collects_self() {
        let (procs, me, _) = collect();
        assert!(procs.iter().any(|p| p.pid == me));
    }
}
