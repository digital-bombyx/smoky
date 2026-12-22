//! Сбор данных о системе Windows. Порт `Collectors.ps1` из IRScout.
//!
//! Каждая функция только собирает данные и ничего не анализирует.
//! Анализ — в `smoky-analysis`. На других ОС часть коллекторов
//! возвращает пустые списки: так рабочее пространство собирается и
//! тестируется в CI на Linux.

pub mod artifacts;
pub mod browsers;
pub mod config;
pub mod defense;
pub mod dns;
pub mod drivers;
pub mod events;
pub mod files;
pub mod fim;
pub mod memory;
pub mod modules;
pub mod network;
pub mod persistence;
pub mod process;
pub mod removable;
pub mod system;
pub mod tasks;

use smoky_core::snapshot::SystemSnapshot;
use smoky_core::Rules;

/// Этап сбора — для вывода прогресса в CLI и UI.
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize, &str);

/// Собрать полный снимок системы.
pub fn collect(rules: &Rules, progress: Progress<'_>) -> SystemSnapshot {
    collect_cancellable(rules, progress, &|| false).expect("never cancelled")
}

/// Собрать снимок с возможностью отмены: `cancelled()` проверяется перед
/// каждым шагом, при отмене — `None`.
pub fn collect_cancellable(
    rules: &Rules,
    progress: Progress<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Option<SystemSnapshot> {
    const STEPS: usize = 18;
    #[cfg(windows)]
    com_init();
    let env = system::env_paths();
    let mut progress = |step: usize, total: usize, what: &str| -> Option<()> {
        if cancelled() {
            return None;
        }
        progress(step, total, what);
        Some(())
    };
    progress(1, STEPS, "Collecting process data")?;
    let (processes, self_pid, parent_pid) = process::collect();
    progress(2, STEPS, "Collecting network connections")?;
    let connections = network::collect();
    progress(3, STEPS, "Collecting autorun entries")?;
    let autoruns = persistence::run_keys(&rules.persistence.run_keys);
    progress(4, STEPS, "Analyzing scheduled tasks")?;
    let tasks = tasks::collect(&env.system_root);
    progress(5, STEPS, "Analyzing Windows services")?;
    let services = persistence::services();
    progress(6, STEPS, "Collecting DNS cache")?;
    let dns = dns::collect();
    progress(7, STEPS, "Collecting Prefetch data")?;
    let prefetch = artifacts::prefetch(&env.system_root);
    progress(8, STEPS, "Checking named pipes")?;
    let pipes = artifacts::pipes();
    progress(
        9,
        STEPS,
        "Checking extended persistence (Winlogon/IFEO/Startup/PS profiles/COM)",
    )?;
    let persistence = persistence::extended();
    progress(10, STEPS, "Checking WMI subscriptions")?;
    let wmi = defense::wmi_subscriptions();
    progress(11, STEPS, "Checking BITS jobs")?;
    let bits = defense::bits_jobs();
    progress(12, STEPS, "Collecting security events (last 24h)")?;
    let events = events::collect(&rules.critical_event_ids);
    progress(
        13,
        STEPS,
        "Checking defense configuration (Defender/Firewall/RDP/Admins)",
    )?;
    let defense = defense::defense_config();
    progress(14, STEPS, "Checking browser extensions")?;
    let browser_extensions = browsers::collect();
    progress(15, STEPS, "Checking loaded drivers")?;
    let drivers = drivers::collect(&env.system_root);
    let browser_file_holders = browsers::credential_holders();
    progress(16, STEPS, "Checking removable drives")?;
    let removable = removable::collect();
    progress(17, STEPS, "Listing DLLs loaded into processes")?;
    let modules = modules::collect(&processes, self_pid, &env);
    progress(
        18,
        STEPS,
        "Checking system settings (hosts, policies, Windows Update)",
    )?;
    let hosts = config::hosts(&env.system_root);
    let registry = config::registry();
    let windows_update = config::windows_update();

    Some(SystemSnapshot {
        collected_at: Some(chrono::Local::now()),
        is_admin: system::is_admin(),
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
        wmi,
        bits,
        events,
        defense,
        browser_extensions,
        drivers,
        browser_file_holders,
        removable,
        modules,
        hosts,
        registry,
        windows_update,
    })
}

/// Инициализировать COM в текущем потоке (MTA) и политику безопасности
/// процесса — так же, как это делает крейт `wmi`, чтобы порядок вызовов
/// WMI и прочего COM не имел значения. Повторный вызов безвреден.
#[cfg(windows)]
pub(crate) fn com_init() {
    use windows::Win32::System::Com::{
        CoInitializeEx, CoInitializeSecurity, COINIT_MULTITHREADED, EOAC_NONE,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    unsafe {
        // S_FALSE — уже инициализирован; RPC_E_CHANGED_MODE — поток в STA,
        // COM всё равно работает
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        // RPC_E_TOO_LATE — политику уже задали (например, крейт wmi)
        let _ = CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        );
    }
}
