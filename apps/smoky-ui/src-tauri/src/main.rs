//! smoky — интерфейс. Окно на Tauri 2, вся работа — в крейтах smoky-*
//! через [`smoky_app`]; здесь только команды для фронтенда.

// В релизе не открывать консольное окно рядом с интерфейсом
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(commands::State::default())
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::db_info,
            commands::update_rules,
            commands::run_triage,
            commands::scan_paths,
            commands::cancel_scan,
            commands::quarantine_list,
            commands::quarantine_file,
            commands::quarantine_restore,
            commands::quarantine_delete,
            commands::reports_list,
            commands::report_load,
            commands::restart_as_admin,
        ])
        .run(tauri::generate_context!())
        .expect("не удалось запустить smoky");
}
