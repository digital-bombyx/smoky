//! Снимок системы: «сырые» данные, которые собирают коллекторы
//! (`smoky-collectors`) и разбирает анализ (`smoky-analysis`).
//! Только данные, без логики — так анализ тестируется на любой ОС.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

pub use crate::lnk::Shortcut;
pub use crate::motw::ZoneInfo;

/// Процесс. Имя — как в Win32_Process.Name, с расширением (`svchost.exe`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub owner: Option<String>,
    /// Время запуска, секунды Unix (0 — неизвестно). Нужно, чтобы не
    /// принять за родителя процесс с переиспользованным PID.
    #[serde(default)]
    pub start_time: u64,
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutorunEntry {
    /// Ключ: `HKLM\…`, `HKCU\…` (проверяемый пользователь) или
    /// `HKU\S-1-5-21-…\…` (другой пользователь, вошедший в систему).
    pub key: String,
    pub name: String,
    pub value: String,
    /// Когда ключ последний раз менялся (у реестра время есть только у
    /// ключа, не у значения).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Local>>,
    /// Пометка «скачано из интернета» у запускаемого файла.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<ZoneInfo>,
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
    /// `Shell` из HKCU (переопределяет системный для пользователя).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_shell: String,
}

/// IFEO: отладчик, назначенный программе.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfeoEntry {
    pub target: String,
    /// Отладчик; для `VerifierDlls` — список DLL, для `SilentProcessExit`
    /// — `MonitorProcess`.
    pub debugger: String,
    /// Откуда запись: пусто — `Debugger`, `SilentProcessExit`,
    /// `VerifierDlls`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Для `SilentProcessExit`: в IFEO выставлен `GlobalFlag` 0x200 —
    /// монитор действительно запускается.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub active: bool,
}

/// Файл в папке автозагрузки.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupItem {
    pub folder: String,
    pub name: String,
    /// Расширение в нижнем регистре с точкой: `.lnk`
    pub extension: String,
    pub last_write: Option<DateTime<Local>>,
    /// Для `.lnk`: читаемые строки ярлыка (цель, аргументы) — без
    /// разбора формата, для эвристик.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub link_strings: String,
    /// Для `.lnk`: разобранный ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Shortcut>,
    /// Пометка «скачано из интернета» у самого файла.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<ZoneInfo>,
    /// Для `.lnk`: пометка у файла, на который ведёт ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_zone: Option<ZoneInfo>,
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

/// Вид малоизвестной точки автозапуска.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutostartKind {
    /// AppInit_DLLs, если их загрузка включена.
    AppInit,
    AppCert,
    /// Пакеты LSA: проверка подлинности, безопасность, фильтры паролей.
    Lsa,
    SecurityProvider,
    PrintMonitor,
    PrintProvider,
    Netsh,
    TimeProvider,
    /// Сетевой провайдер: получает пароль при входе.
    NetworkProvider,
    /// DLL службы, работающей внутри svchost.exe.
    ServiceDll,
    /// Профилировщик .NET: путь к DLL или CLSID, если пути нет.
    Profiler,
    StartupHook,
    BootExecute,
    ActiveSetup,
    LogonScript,
    Screensaver,
}

/// Одна запись малоизвестной точки автозапуска.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartPoint {
    pub kind: AutostartKind,
    pub key: String,
    /// Имя значения или подключа.
    pub name: String,
    /// Файл или команда с развёрнутыми переменными.
    pub value: String,
}

/// Расширенные точки закрепления (аналог `Get-IRExtendedPersistence`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtendedPersistence {
    pub winlogon: Option<WinlogonInfo>,
    pub ifeo: Vec<IfeoEntry>,
    pub startup: Vec<StartupItem>,
    pub ps_profiles: Vec<PsProfile>,
    pub com: Vec<ComEntry>,
    /// Команды из окна «Выполнить» (Win+R), `Explorer\RunMRU`: туда
    /// вставляют команду жертвы ClickFix.
    #[serde(default)]
    pub run_mru: Vec<String>,
    /// Пути, набранные в адресной строке Проводника
    /// (`Explorer\TypedPaths`): так работает FileFix.
    #[serde(default)]
    pub typed_paths: Vec<String>,
    /// Подозрительные команды из истории PowerShell (PSReadLine). Вся
    /// история сюда не попадает: в ней бывают пароли и личное.
    #[serde(default)]
    pub ps_history: Vec<String>,
    /// Библиотеки типов, зарегистрированные для пользователя
    /// (`HKCU\Software\Classes\TypeLib`).
    #[serde(default)]
    pub typelibs: Vec<TypeLibEntry>,
    /// Малоизвестные точки автозапуска, вместе со стандартными.
    #[serde(default)]
    pub points: Vec<AutostartPoint>,
}

/// Библиотека типов COM: GUID и путь (`…\{ver}\{lcid}\win32|win64`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TypeLibEntry {
    pub guid: String,
    pub path: String,
}

/// Служба Windows.
/// WMI-подписка: фильтр событий (`__EventFilter`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiFilter {
    pub name: String,
    pub query: String,
    pub query_language: String,
}

/// WMI-потребитель: что выполняется при срабатывании фильтра.
/// `kind` — класс (`CommandLineEventConsumer`, `ActiveScriptEventConsumer`),
/// `command` — командная строка или текст скрипта.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiConsumer {
    pub name: String,
    pub kind: String,
    pub command: String,
}

/// Связка фильтра и потребителя (`__FilterToConsumerBinding`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiBinding {
    pub filter: String,
    pub consumer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WmiSubscriptions {
    pub filters: Vec<WmiFilter>,
    pub consumers: Vec<WmiConsumer>,
    pub bindings: Vec<WmiBinding>,
}

/// Состояние Microsoft Defender (`MSFT_MpComputerStatus`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderStatus {
    pub antivirus_enabled: bool,
    pub realtime_enabled: bool,
    pub tamper_protected: bool,
    /// Возраст антивирусных баз в днях.
    pub signature_age_days: Option<u32>,
}

/// Исключения Defender (`MSFT_MpPreference`). Читаются только с правами
/// администратора.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderExclusions {
    pub paths: Vec<String>,
    pub processes: Vec<String>,
    pub extensions: Vec<String>,
}

impl DefenderExclusions {
    pub fn total(&self) -> usize {
        self.paths.len() + self.processes.len() + self.extensions.len()
    }
}

/// Угроза, для которой Defender настроен «разрешать»
/// (`ThreatIDDefaultAction` = 6). Так ведёт себя кнопка «Разрешить на
/// устройстве», и так же это делает вредонос с правами администратора.
/// Разрешается не файл, а всё, что Defender опознает этой угрозой.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderAllowedThreat {
    pub id: String,
    /// Имя из `MSFT_MpThreat`, пусто, если Defender его не отдал.
    pub name: String,
    /// `local` — настройка Defender, `policy` — групповая политика.
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RdpInfo {
    pub enabled: bool,
    pub nla_required: bool,
}

/// Профиль Windows Firewall (Domain / Private / Public).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallProfile {
    pub name: String,
    pub enabled: bool,
}

/// Включённое правило фаервола, разрешающее входящие для программы.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallRule {
    pub name: String,
    pub program: String,
    pub profile: String,
}

/// Конфигурация защиты: Defender, RDP, администраторы, фаервол.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenseConfig {
    /// `None` — Defender не ответил (выключен, заменён или нет WMI-класса).
    pub defender: Option<DefenderStatus>,
    /// `None` — исключения не прочитать (нет прав или нет Defender).
    pub exclusions: Option<DefenderExclusions>,
    /// Разрешённые угрозы. Раздел реестра читается и без прав.
    #[serde(default)]
    pub allowed_threats: Vec<DefenderAllowedThreat>,
    pub rdp: Option<RdpInfo>,
    /// Члены группы локальных администраторов (`DOMAIN\name`).
    pub local_admins: Vec<String>,
    /// Встроенная учётная запись Administrator (RID 500) включена.
    pub builtin_admin_enabled: bool,
    pub firewall_profiles: Vec<FirewallProfile>,
    /// Антивирусы и фаерволы, зарегистрированные в Центре безопасности.
    pub av_products: Vec<String>,
    /// `pathToSignedProductExe` сторонних антивирусов (не Defender): по
    /// ним проверяем, что регистрация не поддельная (defendnot и т.п.).
    #[serde(default)]
    pub av_product_exes: Vec<String>,
    pub firewall_products: Vec<String>,
    /// Включённые правила, разрешающие входящие для конкретной программы.
    pub firewall_inbound_allow: Vec<FirewallRule>,
    /// Антивирусу запрещено подключаться к дискам разработчика (Dev Drive):
    /// `FilterManager\FltmgrDevDriveAllowAntivirusFilter` = 0.
    #[serde(default)]
    pub dev_drive_av_blocked: bool,
    /// Защита ядра. `None` — снимок старой версии или не Windows.
    #[serde(default)]
    pub kernel: Option<KernelProtection>,
}

/// Защита ядра от чужих и уязвимых драйверов. `None` — не узнать.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelProtection {
    /// Флаги проверки подписи драйверов, как их сообщает ядро.
    pub code_integrity: Option<u32>,
    /// `CI\Config\VulnerableDriverBlocklistEnable`.
    pub driver_blocklist: Option<u32>,
    /// Целостность памяти включена в настройках (работает ли — в флагах).
    pub memory_integrity_set: Option<u32>,
    pub secure_boot: Option<bool>,
    pub secure_boot_capable: Option<bool>,
}

/// Событие журнала Windows: ID, время и поля `EventData`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: u32,
    pub time: Option<DateTime<Local>>,
    pub data: std::collections::BTreeMap<String, String>,
}

/// Задание BITS (`Get-BitsTransfer -AllUsers`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BitsJob {
    pub name: String,
    pub state: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub path_name: String,
    pub start_name: String,
    pub start_mode: String,
    pub state: String,
}

/// Статус подписи файла, изменённого после подписания (TRUST_E_BAD_DIGEST).
pub const SIG_HASH_MISMATCH: &str = "HashMismatch";
/// Статус действительной подписи, сертификат которой в блок-листе abuse.ch.
pub const SIG_BLOCKLISTED: &str = "Blocklisted";

/// Результат проверки Authenticode-подписи.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// `Valid`, `NotSigned`, `HashMismatch`, `Revoked`, `Blocklisted`,
    /// `Invalid (0x…)`, `FileNotFound`, `Error`
    pub status: String,
    pub signer: String,
    pub trusted: bool,
    /// SHA-256 сертификата подписи (hex, нижний регистр).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_sha256: String,
    /// Сертификат в блок-листе abuse.ch: какой вредонос им подписывали.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocklisted: Option<String>,
}

impl SignatureInfo {
    /// Подпись есть, но файл изменили после подписания.
    pub fn is_tampered(&self) -> bool {
        self.status == SIG_HASH_MISMATCH
    }

    /// Сверить сертификат с блок-листом abuse.ch. Подпись при этом верна,
    /// но больше ничего не доказывает: доверие снимается. У изменённого
    /// файла (`HashMismatch`) подпись чужая, по ней судить нельзя.
    pub fn apply_blocklist(&mut self, iocs: &crate::ioc::IocSet) {
        if self.cert_sha256.is_empty() || self.is_tampered() {
            return;
        }
        let Some(info) = iocs.cert(&self.cert_sha256) else {
            return;
        };
        self.blocklisted = Some(if info.malware.is_empty() {
            "malware".into()
        } else {
            info.malware.clone()
        });
        if self.trusted {
            self.trusted = false;
            self.status = SIG_BLOCKLISTED.into();
        }
    }

    pub fn not_found() -> Self {
        Self {
            status: "FileNotFound".into(),
            ..Default::default()
        }
    }
}

/// Сведения о файле, которые записал его автор. Проверить их нечем:
/// любой может указать здесь Microsoft.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    pub company: String,
    pub product: String,
    pub original_name: String,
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

/// Расширение браузера в одном профиле.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserExtension {
    /// `Chrome`, `Edge`, `Brave`, `Vivaldi`, `Yandex`, `Firefox`
    pub browser: String,
    /// Папка пользователя Windows (`C:\Users\<user>`): имя.
    pub user: String,
    /// Профиль браузера (`Default`, `Profile 1`, папка профиля Firefox).
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    /// Откуда установлено: `store`, `unpacked` (режим разработчика),
    /// `policy`, `external`, `sideloaded` (без адреса магазина).
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub update_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Сайты, к которым есть доступ (host permissions и content scripts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    pub enabled: bool,
    /// Firefox: подписано Mozilla. У Chromium — `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
}

/// Принудительная установка расширения групповой политикой.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionPolicy {
    pub browser: String,
    /// Ключ реестра, где нашлась запись.
    pub key: String,
    /// Id расширения (у Firefox — пусто, только адрес).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// Адрес обновления или установки.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserExtensions {
    pub extensions: Vec<BrowserExtension>,
    pub policies: Vec<ExtensionPolicy>,
}

/// Чужой процесс держит открытым файл с паролями или cookies браузера.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserFileHolder {
    pub browser: String,
    pub file: String,
    pub pid: u32,
    /// Имя приложения от Restart Manager (если процесса нет в снимке).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app: String,
}

/// Загруженный драйвер ядра.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriverInfo {
    pub name: String,
    pub path: String,
    /// SHA-256 файла; пусто — файл не прочитать.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

/// Строка файла hosts: адрес и имена, которые на него указывают.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntry {
    pub ip: String,
    pub names: Vec<String>,
}

/// Значение реестра из фиксированного списка, который читает коллектор:
/// политики, UAC, ассоциация `.exe`, ключи обхода UAC. `name` пустое —
/// значение по умолчанию (или проверяется само наличие ключа).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValue {
    /// Полный путь ключа: `HKCU\Software\…`, `HKLM\SOFTWARE\…`.
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Данные строкой: число для DWORD, текст для строк.
    pub data: String,
}

/// Состояние Windows Update по локальным данным агента обновлений
/// (без запроса к серверам Microsoft).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowsUpdateStatus {
    /// Названия неустановленных обновлений безопасности и критических.
    pub pending_security: Vec<String>,
    /// Прочие неустановленные обновления (без антивирусных баз).
    pub pending_other: u32,
    /// Ждёт перезагрузки, чтобы закончить установку.
    pub reboot_required: bool,
    /// Последний успешный поиск обновлений. `None` — неизвестно.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_search: Option<DateTime<Local>>,
    /// Локальный поиск выполнен: без него списки выше пусты.
    pub searched: bool,
}

/// Имена источников в [`SystemSnapshot::unread`]. Попадают в отчёты —
/// не переименовывать.
pub mod source {
    pub const NETWORK: &str = "network";
    pub const DNS: &str = "dns";
    pub const PIPES: &str = "pipes";
    pub const WMI: &str = "wmi";
    pub const BITS: &str = "bits";
    pub const REGISTRY: &str = "registry";
    pub const PS_HISTORY: &str = "ps_history";
}

/// Всё, что собрали коллекторы за один проход.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemSnapshot {
    /// Время сбора: от него считаются окна вроде «за последние 24 ч»
    pub collected_at: Option<DateTime<Local>>,
    /// Снимок собран с правами администратора.
    pub is_admin: bool,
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
    pub wmi: WmiSubscriptions,
    pub bits: Vec<BitsJob>,
    /// `None` — журнал безопасности не прочитать (нужны права администратора).
    pub events: Option<Vec<SecurityEvent>>,
    pub defense: DefenseConfig,
    /// Расширения браузеров всех профилей.
    #[serde(default)]
    pub browser_extensions: BrowserExtensions,
    /// Загруженные драйверы ядра.
    #[serde(default)]
    pub drivers: Vec<DriverInfo>,
    /// Кто держит открытыми файлы паролей и cookies браузеров.
    #[serde(default)]
    pub browser_file_holders: Vec<BrowserFileHolder>,
    /// Подключённые съёмные диски (флешки) и что лежит в их корне.
    #[serde(default)]
    pub removable: Vec<RemovableDrive>,
    /// DLL, загруженные в процессы, кроме лежащих в Windows и Program
    /// Files (их слишком много, и подменить их без прав администратора
    /// нельзя).
    #[serde(default)]
    pub modules: Vec<LoadedModule>,
    /// Записи файла hosts. `None` — файл не прочитать.
    #[serde(default)]
    pub hosts: Option<Vec<HostsEntry>>,
    /// Политики, UAC и ассоциации из реестра. `None` — не собирались
    /// (не Windows).
    #[serde(default)]
    pub registry: Option<Vec<RegistryValue>>,
    /// `None` — агент обновлений не ответил (служба выключена и т.п.).
    #[serde(default)]
    pub windows_update: Option<WindowsUpdateStatus>,
    /// Записей hosts больше предела: сохранены не все.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hosts_truncated: bool,
    /// Источники, которые прочитать не удалось или удалось не полностью
    /// (имена из [`source`]). Без отметки пустой список неотличим от
    /// «ничего нет». В старых снимках поля нет.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<String>,
}

impl SystemSnapshot {
    /// Источник (имя из [`source`]) не прочитан или прочитан не полностью.
    pub fn is_unread(&self, source: &str) -> bool {
        self.unread.iter().any(|s| s == source)
    }
}

/// DLL, загруженная в процесс.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedModule {
    pub pid: u32,
    pub path: String,
}

/// `autorun.inf` в корне съёмного диска.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunInf {
    /// `open=` и `shellexecute=` из `[autorun]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// Пункты контекстного меню `shell\…\command=` (подмена «Открыть»).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_commands: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon: String,
}

/// Ярлык в корне съёмного диска.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriveShortcut {
    pub name: String,
    /// `None` — файл не разобрался как ярлык.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Shortcut>,
}

/// Съёмный диск: корень, метка тома и подозрительное содержимое корня.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemovableDrive {
    /// `E:\`
    pub root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autorun: Option<AutorunInf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<DriveShortcut>,
    /// Скрытые (или системные) папки и файлы в корне.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<String>,
    /// Исполняемые файлы и скрипты в корне.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executables: Vec<String>,
    /// Корень не прочитан (нет носителя, нет доступа).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unread_sources_are_optional_in_json() {
        // Полный снимок не меняет вида, а снимок без новых полей читается
        let mut json = serde_json::to_value(SystemSnapshot::default()).unwrap();
        assert!(json.get("unread").is_none());
        assert!(json.get("hosts_truncated").is_none());
        let s: SystemSnapshot = serde_json::from_value(json.clone()).unwrap();
        assert!(!s.is_unread(source::DNS));
        json["unread"] = serde_json::json!(["dns", "from a newer version"]);
        let s: SystemSnapshot = serde_json::from_value(json).unwrap();
        assert!(s.is_unread(source::DNS));
        assert!(!s.is_unread(source::WMI));
    }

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
