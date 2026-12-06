//! Команды для фронтенда. Долгие операции (триаж, проверка, загрузка
//! базы) идут в отдельном потоке и шлют прогресс событиями.

use serde::Serialize;
use smoky_app::{paths, reports};
use smoky_core::Report;
use smoky_scanner::{Quarantine, QuarantineEntry, ScanOptions, SignatureDb};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

/// Состояние приложения: загруженная база и флаги занятости.
#[derive(Default)]
pub struct State {
    db: Mutex<Option<Arc<SignatureDb>>>,
    triage_busy: AtomicBool,
    scan_busy: AtomicBool,
    update_busy: AtomicBool,
    scan_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

type Res<T> = Result<T, String>;

/// Снимает флаг занятости при выходе из области видимости.
struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    fn take(flag: &'a AtomicBool, what: &str) -> Res<Self> {
        if flag.swap(true, Ordering::SeqCst) {
            return Err(format!("{what} уже выполняется"));
        }
        Ok(Self(flag))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Выполнить тяжёлую работу в отдельном потоке, не блокируя окно.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
pub struct AppInfo {
    version: String,
    is_admin: bool,
    portable: bool,
    data_dir: String,
    computer_name: String,
    os: String,
    user: String,
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    let sys = smoky_collectors::system::system_info();
    AppInfo {
        version: smoky_core::VERSION.to_string(),
        is_admin: sys.is_admin,
        portable: paths::is_portable(),
        data_dir: paths::data_dir().display().to_string(),
        computer_name: sys.computer_name,
        os: sys.os,
        user: sys.current_user,
    }
}

#[derive(Serialize)]
pub struct DbInfo {
    builtin_only: bool,
    package: Option<String>,
    version: Option<String>,
    downloaded: Option<chrono::DateTime<chrono::Local>>,
    rule_count: usize,
    skipped_rules: usize,
    dir: String,
    /// Дней с загрузки; `None` — базы нет.
    age_days: Option<i64>,
    /// Пора обновить (нет базы или она старше недели).
    stale: bool,
}

fn db_info_of(db: &SignatureDb) -> DbInfo {
    DbInfo {
        builtin_only: db.builtin_only,
        package: db.info.as_ref().map(|i| i.package.clone()),
        version: db.info.as_ref().map(|i| i.version.clone()),
        downloaded: db.info.as_ref().and_then(|i| i.downloaded),
        rule_count: db.rule_count,
        skipped_rules: db.sources.iter().map(|s| s.errors.len()).sum(),
        dir: paths::signatures_dir().display().to_string(),
        age_days: smoky_app::db_age_days(db),
        stale: smoky_app::db_stale(db),
    }
}

#[tauri::command]
pub async fn db_info(state: tauri::State<'_, State>) -> Res<DbInfo> {
    // Первая загрузка собирает или читает кэш — это секунды, не держим окно
    let db = {
        let guard = state.db.lock().map_err(|e| e.to_string())?;
        guard.clone()
    };
    let db = match db {
        Some(db) => db,
        None => {
            let loaded = blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?;
            let loaded = Arc::new(loaded);
            *state.db.lock().map_err(|e| e.to_string())? = Some(loaded.clone());
            loaded
        }
    };
    Ok(db_info_of(&db))
}

#[tauri::command]
pub async fn update_rules(
    app: AppHandle,
    state: tauri::State<'_, State>,
    package: String,
) -> Res<DbInfo> {
    let _busy = Busy::take(&state.update_busy, "Обновление базы")?;
    let dir = paths::signatures_dir();
    blocking(move || {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        smoky_scanner::update::update(&dir, &package, &mut |m| {
            let _ = app.emit("update-log", m);
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    })
    .await?;
    let state_db = {
        let db = blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?;
        Arc::new(db)
    };
    *state.db.lock().map_err(|e| e.to_string())? = Some(state_db.clone());
    Ok(db_info_of(&state_db))
}

#[derive(Serialize)]
pub struct RunResult {
    report: Report,
    report_id: String,
    report_path: String,
}

fn report_id(path: &Path) -> String {
    path.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[derive(Clone, Serialize)]
struct TriageProgress {
    step: usize,
    total: usize,
    what: String,
}

#[tauri::command]
pub async fn run_triage(
    app: AppHandle,
    state: tauri::State<'_, State>,
    no_baseline: bool,
) -> Res<RunResult> {
    let _busy = Busy::take(&state.triage_busy, "Триаж")?;
    blocking(move || {
        let mut progress = |step: usize, total: usize, what: &str| {
            let _ = app.emit(
                "triage-progress",
                TriageProgress {
                    step,
                    total,
                    what: what.to_string(),
                },
            );
        };
        // Без прав триаж уходит в отдельный процесс через UAC
        if !smoky_collectors::system::is_admin() {
            let v = crate::elevated::run(no_baseline, &mut progress)?;
            return Ok(RunResult {
                report_id: report_id(&v.path),
                report_path: v.path.display().to_string(),
                report: v.report,
            });
        }
        let opts = smoky_app::TriageOptions {
            no_baseline,
            ..Default::default()
        };
        let res = smoky_app::triage(&opts, &mut progress).map_err(|e| e.to_string())?;
        Ok(RunResult {
            report_id: report_id(&res.report_path),
            report_path: res.report_path.display().to_string(),
            report: res.report,
        })
    })
    .await
}

#[derive(Clone, Serialize)]
struct ScanProgress {
    engine: String,
    done: usize,
    total: usize,
    file: String,
}

#[derive(Serialize)]
pub struct ScanResult {
    #[serde(flatten)]
    run: RunResult,
    files_scanned: usize,
    bytes_scanned: u64,
    skipped: usize,
    cancelled: bool,
}

#[tauri::command]
pub async fn scan_paths(
    app: AppHandle,
    state: tauri::State<'_, State>,
    paths: Vec<String>,
    quarantine: bool,
) -> Res<ScanResult> {
    if paths.is_empty() {
        return Err("Не выбрано ни одного файла или папки".into());
    }
    let _busy = Busy::take(&state.scan_busy, "Проверка")?;
    let cancel = Arc::new(AtomicBool::new(false));
    *state.scan_cancel.lock().map_err(|e| e.to_string())? = Some(cancel.clone());

    let db = {
        let st: &State = &state;
        // Загрузка базы может занять секунды — тоже в фоне
        let cached = st.db.lock().map_err(|e| e.to_string())?.clone();
        match cached {
            Some(db) => db,
            None => {
                let db = Arc::new(
                    blocking(|| smoky_app::load_db(None).map_err(|e| e.to_string())).await?,
                );
                *st.db.lock().map_err(|e| e.to_string())? = Some(db.clone());
                db
            }
        }
    };

    let result = blocking(move || {
        let targets: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let clamav = smoky_app::clamav_from_settings(&smoky_app::settings::Settings::load());
        let opts = smoky_app::ScanFilesOptions {
            clamav,
            scan: ScanOptions {
                cancel: Some(cancel),
                ..Default::default()
            },
            quarantine_alerts: quarantine,
            ..Default::default()
        };
        // Не чаще 10 событий в секунду: на больших папках файлов тысячи
        let last = Mutex::new(Instant::now() - Duration::from_secs(1));
        let res = smoky_app::scan_files(&targets, &db, &opts, &|engine, done, total, file| {
            let mut l = match last.lock() {
                Ok(l) => l,
                Err(_) => return,
            };
            if done == 0 || done == total || l.elapsed() >= Duration::from_millis(100) {
                *l = Instant::now();
                let _ = app.emit(
                    "scan-progress",
                    ScanProgress {
                        engine: engine.to_string(),
                        done,
                        total,
                        file: file.display().to_string(),
                    },
                );
            }
        })
        .map_err(|e| e.to_string())?;
        Ok(ScanResult {
            files_scanned: res.summary.files_scanned,
            bytes_scanned: res.summary.bytes_scanned,
            skipped: res.summary.skipped.len(),
            cancelled: res.summary.cancelled,
            run: RunResult {
                report_id: report_id(&res.report_path),
                report_path: res.report_path.display().to_string(),
                report: res.report,
            },
        })
    })
    .await;
    *state.scan_cancel.lock().map_err(|e| e.to_string())? = None;
    result
}

#[tauri::command]
pub fn cancel_scan(state: tauri::State<'_, State>) {
    if let Ok(guard) = state.scan_cancel.lock() {
        if let Some(c) = guard.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }
}

fn quarantine() -> Quarantine {
    Quarantine::new(paths::quarantine_dir())
}

// Карантин и отчёты читают и хэшируют файлы целиком: в фоновом потоке,
// иначе синхронная команда в главном потоке замораживает окно.

#[tauri::command]
pub async fn quarantine_list() -> Res<Vec<QuarantineEntry>> {
    blocking(|| Ok(quarantine().list())).await
}

/// `sha256` — хэш файла на момент проверки: если файл с тех пор подменили,
/// в карантин он не уйдёт (и не будет удалён).
#[tauri::command]
pub async fn quarantine_file(
    path: String,
    rules: Vec<String>,
    sha256: Option<String>,
) -> Res<QuarantineEntry> {
    blocking(move || {
        quarantine()
            .put_checked(Path::new(&path), rules, sha256.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn quarantine_restore(id: String) -> Res<String> {
    blocking(move || {
        quarantine()
            .restore(&id, None)
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn quarantine_delete(id: String) -> Res<()> {
    blocking(move || {
        quarantine()
            .delete(&id)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn reports_list() -> Res<Vec<reports::ReportEntry>> {
    blocking(|| Ok(reports::list(&paths::scans_dir()))).await
}

#[tauri::command]
pub async fn report_load(id: String) -> Res<Report> {
    blocking(move || reports::load_by_id(&paths::scans_dir(), &id).map_err(|e| e.to_string())).await
}

/// Перезапустить smoky с правами администратора (запрос UAC).
#[tauri::command]
pub fn settings_get() -> smoky_app::settings::Settings {
    smoky_app::settings::Settings::load()
}

#[tauri::command]
pub fn settings_set(settings: smoky_app::settings::Settings) -> Res<()> {
    settings.save().map_err(|e| e.to_string())
}

/// Репутация хэшей по ключам из настроек.
#[tauri::command]
pub async fn lookup_hashes(hashes: Vec<String>) -> Res<Vec<smoky_scanner::reputation::Reputation>> {
    let keys = smoky_app::settings::Settings::load().reputation;
    if !keys.any() {
        return Err("Нет ключа MalwareBazaar или VirusTotal: добавьте его в «О программе»".into());
    }
    blocking(move || Ok(smoky_scanner::reputation::lookup(&keys, &hashes))).await
}

/// Найти ClamAV по пути из настроек (или в стандартных местах).
#[tauri::command]
pub async fn clamav_status(path: String) -> Res<Option<smoky_scanner::clamav::ClamInfo>> {
    blocking(move || Ok(smoky_scanner::clamav::detect(Some(&path)))).await
}

/// Флаг запуска MCP-сервера: `smoky.exe --mcp`.
pub const MCP_FLAG: &str = "--mcp";

#[derive(Serialize)]
pub struct McpStatus {
    /// Claude Desktop установлен (есть папка его настроек).
    claude_desktop: bool,
    /// smoky прописан в конфиге и указывает на этот exe.
    connected: bool,
    /// Команда для Claude Code.
    claude_code_command: String,
}

fn this_exe() -> Res<PathBuf> {
    std::env::current_exe().map_err(|e| e.to_string())
}

fn desktop_configs() -> Vec<PathBuf> {
    smoky_app::mcp::claude_desktop::config_dirs()
        .into_iter()
        .map(|d| d.join("claude_desktop_config.json"))
        .collect()
}

#[tauri::command]
pub fn mcp_status() -> Res<McpStatus> {
    let exe = this_exe()?;
    let configs = desktop_configs();
    Ok(McpStatus {
        claude_desktop: !configs.is_empty(),
        connected: configs
            .iter()
            .any(|c| smoky_app::mcp::claude_desktop::is_registered(c, &exe)),
        claude_code_command: format!("claude mcp add smoky -- \"{}\" {MCP_FLAG}", exe.display()),
    })
}

/// Прописать smoky в Claude Desktop. Подхватится после перезапуска Claude.
#[tauri::command]
pub fn mcp_connect() -> Res<()> {
    let exe = this_exe()?;
    let configs = desktop_configs();
    if configs.is_empty() {
        return Err("Claude Desktop не найден: установите его с claude.ai/download".into());
    }
    for c in configs {
        smoky_app::mcp::claude_desktop::register(&c, &exe, &[MCP_FLAG])?;
    }
    Ok(())
}

#[tauri::command]
pub fn mcp_disconnect() -> Res<()> {
    for c in desktop_configs() {
        smoky_app::mcp::claude_desktop::unregister(&c)?;
    }
    Ok(())
}

/// Пути, с которыми smoky запустили (`--scan` из проводника).
pub struct Startup(pub Mutex<Vec<String>>);

/// Вывести окно на передний план (второй запуск smoky).
pub fn focus_main(app: &AppHandle) {
    use tauri::Manager;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Пути из командной строки; отдаются один раз.
#[tauri::command]
pub fn take_startup_paths(startup: tauri::State<'_, Startup>) -> Vec<String> {
    startup
        .0
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default()
}

#[tauri::command]
pub fn shell_status() -> crate::shell::Status {
    crate::shell::status()
}

#[tauri::command]
pub fn shell_register(lang: String) -> Res<()> {
    crate::shell::register(&lang).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn shell_unregister() -> Res<()> {
    crate::shell::unregister().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_flag() {
        let f = AtomicBool::new(false);
        let b = Busy::take(&f, "x").unwrap();
        assert!(Busy::take(&f, "x").is_err());
        drop(b);
        assert!(Busy::take(&f, "x").is_ok());
    }

    #[test]
    fn report_id_is_dir_name() {
        let p = Path::new("/data/scans/IR_Scan_20261206_011502/scan.json");
        assert_eq!(report_id(p), "IR_Scan_20261206_011502");
    }
}
