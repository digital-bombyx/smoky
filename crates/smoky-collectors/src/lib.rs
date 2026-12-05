//! Сбор данных о системе Windows. Порт `Collectors.ps1` из IRScout.
//!
//! Каждая функция только собирает данные и ничего не анализирует.
//! Анализ — в `smoky-analysis`. На других ОС часть коллекторов
//! возвращает пустые списки: так рабочее пространство собирается и
//! тестируется в CI на Linux.

pub mod artifacts;
pub mod dns;
pub mod files;
pub mod network;
pub mod persistence;
pub mod process;
pub mod system;
pub mod tasks;

use smoky_core::snapshot::SystemSnapshot;
use smoky_core::Rules;

/// Этап сбора — для вывода прогресса в CLI и UI.
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize, &str);

/// Собрать полный снимок системы.
pub fn collect(rules: &Rules, progress: Progress<'_>) -> SystemSnapshot {
    const STEPS: usize = 9;
    let env = system::env_paths();
    progress(1, STEPS, "Collecting process data");
    let (processes, self_pid, parent_pid) = process::collect();
    progress(2, STEPS, "Collecting network connections");
    let connections = network::collect();
    progress(3, STEPS, "Collecting autorun entries");
    let autoruns = persistence::run_keys(&rules.persistence.run_keys);
    progress(4, STEPS, "Analyzing scheduled tasks");
    let tasks = tasks::collect(&env.system_root);
    progress(5, STEPS, "Analyzing Windows services");
    let services = persistence::services();
    progress(6, STEPS, "Collecting DNS cache");
    let dns = dns::collect();
    progress(7, STEPS, "Collecting Prefetch data");
    let prefetch = artifacts::prefetch(&env.system_root);
    progress(8, STEPS, "Checking named pipes");
    let pipes = artifacts::pipes();
    progress(
        9,
        STEPS,
        "Checking extended persistence (Winlogon/IFEO/Startup/PS profiles/COM)",
    );
    let persistence = persistence::extended();

    SystemSnapshot {
        collected_at: Some(chrono::Local::now()),
        self_pid,
        parent_pid,
        env,
        processes,
        connections,
        autoruns,
        tasks,
        services,
        dns,
        prefetch,
        pipes,
        persistence,
    }
}
