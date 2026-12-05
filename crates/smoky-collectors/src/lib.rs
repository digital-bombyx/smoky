//! Сбор данных о системе Windows. Порт `Collectors.ps1` из IRScout.
//!
//! Каждая функция только собирает данные и ничего не анализирует.
//! Анализ — в `smoky-analysis`. На других ОС часть коллекторов
//! возвращает пустые списки: так рабочее пространство собирается и
//! тестируется в CI на Linux.

pub mod files;
pub mod network;
pub mod persistence;
pub mod process;
pub mod system;

use smoky_core::snapshot::SystemSnapshot;
use smoky_core::Rules;

/// Этап сбора — для вывода прогресса в CLI и UI.
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize, &str);

/// Собрать полный снимок системы.
pub fn collect(rules: &Rules, progress: Progress<'_>) -> SystemSnapshot {
    const STEPS: usize = 5;
    progress(1, STEPS, "Collecting process data");
    let (processes, self_pid, parent_pid) = process::collect();
    progress(2, STEPS, "Collecting network connections");
    let connections = network::collect();
    progress(3, STEPS, "Collecting autorun entries");
    let autoruns = persistence::run_keys(&rules.persistence.run_keys);
    progress(4, STEPS, "Analyzing Windows services");
    let services = persistence::services();
    progress(5, STEPS, "Analyzing scheduled tasks");
    // TODO(этап 1): задачи планировщика через COM ITaskService
    let tasks = Vec::new();

    SystemSnapshot {
        self_pid,
        parent_pid,
        env: system::env_paths(),
        processes,
        connections,
        autoruns,
        tasks,
        services,
    }
}
