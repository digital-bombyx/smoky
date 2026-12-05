//! Снимок системы: «сырые» данные, которые собирают коллекторы
//! (`smoky-collectors`) и разбирает анализ (`smoky-analysis`).
//! Только данные, без логики — так анализ тестируется на любой ОС.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

/// Процесс. Имя — как в Win32_Process.Name, с расширением (`svchost.exe`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub owner: Option<String>,
}

impl ProcessInfo {
    /// Имя без расширения в нижнем регистре (`svchost`).
    pub fn base_name(&self) -> String {
        let lower = self.name.to_lowercase();
        match lower.rsplit_once('.') {
            Some((stem, _)) if !stem.is_empty() => stem.to_string(),
            _ => lower,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpState {
    Listen,
    Established,
    Other,
}

/// TCP-соединение (только Listen и Established, как в IRScout).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: TcpState,
}

/// Запись автозапуска из Run/RunOnce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub key: String,
    pub name: String,
    pub value: String,
}

/// Включённая задача планировщика (не из \Microsoft\Windows\).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub name: String,
    /// Папка задачи, например `\` или `\Mozilla\`
    pub path: String,
    /// Исполняемые файлы действий Exec через `; ` (как Actions.Execute)
    pub actions: String,
    /// Аргументы действий через `; `
    pub arguments: String,
    /// Типы триггеров через `; `
    pub triggers: String,
}

/// Запись DNS-кэша (только успешные ответы с TTL > 0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsEntry {
    /// Ключ кэша — запрошенное имя
    pub entry: String,
    /// Имя записи (может отличаться при CNAME)
    pub name: String,
    pub data: String,
    pub ttl: u32,
}

/// Файл Prefetch: какой exe и когда запускался.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchEntry {
    pub name: String,
    pub exe_name: String,
    pub last_write: DateTime<Local>,
    pub size_bytes: u64,
}

/// Winlogon Shell / Userinit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WinlogonInfo {
    pub shell: String,
    pub userinit: String,
}

/// IFEO: отладчик, назначенный программе.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfeoEntry {
    pub target: String,
    pub debugger: String,
}

/// Файл в папке автозагрузки.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub folder: String,
    pub name: String,
    /// Расширение в нижнем регистре с точкой: `.lnk`
    pub extension: String,
    pub last_write: Option<DateTime<Local>>,
}

/// Файл профиля PowerShell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsProfile {
    pub path: String,
    pub size_bytes: u64,
    pub last_write: Option<DateTime<Local>>,
}

/// COM-объект, зарегистрированный для пользователя (HKCU\Software\Classes\CLSID).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComEntry {
    pub clsid: String,
    pub dll: String,
}

/// Расширенные точки закрепления (аналог `Get-IRExtendedPersistence`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtendedPersistence {
    pub winlogon: Option<WinlogonInfo>,
    pub ifeo: Vec<IfeoEntry>,
    pub startup: Vec<StartupItem>,
    pub ps_profiles: Vec<PsProfile>,
    pub com: Vec<ComEntry>,
}

/// Служба Windows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub path_name: String,
    pub start_name: String,
    pub start_mode: String,
    pub state: String,
}

/// Результат проверки Authenticode-подписи.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// `Valid`, `NotSigned`, `Invalid`, `FileNotFound`, `Error`
    pub status: String,
    pub signer: String,
    pub trusted: bool,
}

impl SignatureInfo {
    pub fn not_found() -> Self {
        Self {
            status: "FileNotFound".into(),
            signer: String::new(),
            trusted: false,
        }
    }
}

/// Пути окружения, нужные анализу (временные каталоги и т.п.).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvPaths {
    /// `C:\Windows`
    pub system_root: String,
    /// `C:\Program Files`
    pub program_files: String,
    /// TEMP, TMP, %SystemRoot%\Temp, PUBLIC, AppData\Local\Temp, AppData\Roaming
    pub temp_roots: Vec<String>,
}

/// Всё, что собрали коллекторы за один проход.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemSnapshot {
    /// Время сбора: от него считаются окна вроде «за последние 24 ч»
    pub collected_at: Option<DateTime<Local>>,
    pub self_pid: u32,
    pub parent_pid: Option<u32>,
    pub env: EnvPaths,
    pub processes: Vec<ProcessInfo>,
    pub connections: Vec<Connection>,
    pub autoruns: Vec<AutorunEntry>,
    pub tasks: Vec<ScheduledTask>,
    pub services: Vec<ServiceInfo>,
    pub dns: Vec<DnsEntry>,
    pub prefetch: Vec<PrefetchEntry>,
    /// Имена именованных каналов (без `\\.\pipe\`)
    pub pipes: Vec<String>,
    pub persistence: ExtendedPersistence,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_name() {
        let p = ProcessInfo {
            name: "SvcHost.EXE".into(),
            ..Default::default()
        };
        assert_eq!(p.base_name(), "svchost");
        let p = ProcessInfo {
            name: "System".into(),
            ..Default::default()
        };
        assert_eq!(p.base_name(), "system");
    }
}
