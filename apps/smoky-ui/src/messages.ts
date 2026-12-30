// Тексты находок бэкенд пишет по-английски: отчёты, CLI и MCP читают их как
// есть. Здесь они переводятся для окна и HTML-отчёта на русском. Пути, имена
// правил и заголовки правил Sigma остаются как есть. Нет перевода — текст
// показывается по-английски.
//
// Шаблон — английский текст сообщения из Rust, где `{}` — подставляемое
// значение; в переводе `{1}`, `{2}` … — эти значения по порядку.

type Ru = string | ((g: string[], tCat: (c: string) => string) => string);

const rules: [RegExp, Ru][] = [];

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function add(en: string, ru: Ru) {
  rules.push([new RegExp(`^${en.split("{}").map(esc).join("(.+?)")}$`, "s"), ru]);
}

function addRe(re: RegExp, ru: Ru) {
  rules.push([re, ru]);
}

/** Значения, которые бэкенд подставляет в сообщения словами. */
const values: Record<string, string> = {
  "unknown date": "дата неизвестна",
  "NLA required": "NLA обязательна",
  "NLA NOT required — weaker": "NLA НЕ обязательна — защита слабее",
  "Run dialog (Win+R)": "окно «Выполнить» (Win+R)",
  "Explorer address bar": "адресную строку Проводника",
  added: "добавлена",
  modified: "изменена",
  "executable module": "исполняемый модуль",
  ".NET assembly": "сборка .NET",
  "Connection to a known botnet C2 server": "Подключение к известному серверу C2 ботнета",
  "Connection to an address listed as a botnet C2 server (different port)":
    "Подключение к адресу из списка серверов C2 ботнетов (другой порт)",
  "Process connected to the address of a known botnet C2 domain":
    "Процесс подключён к адресу известного домена C2 ботнета",
  "Browser connected to the address of a known botnet C2 domain (a shared CDN address can also serve other sites)":
    "Браузер подключён к адресу известного домена C2 ботнета (общий адрес CDN может обслуживать и другие сайты)",
  "driver signature checks": "проверка подписи драйверов",
  "memory integrity": "целостность памяти",
  "vulnerable driver blocklist": "список уязвимых драйверов",
  "Task Manager": "диспетчер задач",
  "Registry Editor": "редактор реестра",
  "Command Prompt": "командная строка",
};
const v = (s: string) => values[s] ?? s;

/** Дописанные к итогу проверки уточнения: заменяются по кусочкам. */
function tails(s: string, pairs: [RegExp, string][]): string {
  return pairs.reduce((acc, [re, to]) => acc.replace(re, to), s);
}

// ── Defender, брандмауэр, RDP, учётные записи ──
add("Real-time protection is DISABLED", "Защита в реальном времени ОТКЛЮЧЕНА");
add("Tamper Protection is DISABLED", "Защита от подделки (Tamper Protection) ОТКЛЮЧЕНА");
add("Defender status unavailable — may be replaced or stopped", "Состояние Defender недоступно — возможно, его заменили или остановили");
add(
  "Defender is not active — third-party antivirus registered: {}",
  "Defender не работает — зарегистрирован сторонний антивирус: {1}",
);
add(
  "Defender real-time protection is off — third-party antivirus registered: {}",
  "Защита Defender в реальном времени выключена — зарегистрирован сторонний антивирус: {1}",
);
add(
  "Defender is not active — registered antivirus could not be verified (no signed product exe): {}",
  "Defender не работает, а зарегистрированный антивирус подтвердить не удалось (нет подписанного exe продукта): {1}",
);
add(
  "Defender real-time protection is off — registered antivirus could not be verified (no signed product exe): {}",
  "Защита Defender в реальном времени выключена, а зарегистрированный антивирус подтвердить не удалось (нет подписанного exe продукта): {1}",
);
add("Antivirus signatures are {} days old — update Defender", "Сигнатурам антивируса {1} дн. — обновите Defender");
add("Defender exclusions configured ({}) — verify each one is yours", "В Defender настроены исключения ({1}) — проверьте, что каждое добавили вы");
add("Cannot read Defender preferences", "Не удалось прочитать настройки Defender");
add(
  "Defender is set to allow {} threat(s): {} — any file detected as these runs unhindered",
  "Defender настроен пропускать угрозы ({1}): {2} — любой файл, опознанный как они, запустится беспрепятственно",
);
add(
  "Antivirus is not allowed to scan Dev Drives: files on them skip real-time protection",
  "Антивирусу запрещено проверять Dev Drive: файлы на них не защищаются в реальном времени",
);
add("All Windows Firewall profiles enabled", "Все профили брандмауэра Windows включены");
add(
  "Windows Firewall DISABLED ({}) and no third-party firewall detected — host is exposed",
  "Брандмауэр Windows ОТКЛЮЧЁН ({1}), а стороннего брандмауэра нет — компьютер открыт для сети",
);
add("Windows Firewall disabled ({}) — third-party firewall active: {}", "Брандмауэр Windows отключён ({1}) — работает сторонний брандмауэр: {2}");
add("Inbound-allow firewall rule(s) for programs in Temp/Downloads ({})", "Брандмауэр разрешает входящие подключения программам из Temp/Downloads ({1})");
add("RDP is disabled", "RDP отключён");
add("RDP is ENABLED ({})", (g) => `RDP ВКЛЮЧЁН (${v(g[1])})`);
add("Built-in Administrator account (RID 500) is ENABLED", "Встроенная учётная запись Администратора (RID 500) ВКЛЮЧЕНА");
add("New user account(s) created in last 24h ({})", "За последние 24 часа созданы учётные записи ({1})");
add("Possible brute-force attack: {} failed logins in last 24h", "Возможен подбор пароля: неудачных входов за 24 часа — {1}");
add(
  "Possible brute-force attack: {} failed logins in last 24h — all from {} signing in as its own user, which matches a known Chromium bug (issues.chromium.org/issues/541310282): if you didn't type a password there, it is the browser",
  "Возможен подбор пароля: неудачных входов за 24 часа — {1}. Все от {2} под той же учётной записью, что и сам браузер, — так выглядит известный баг Chromium (issues.chromium.org/issues/541310282): если вы не вводили там пароль, это браузер",
);
add("Security event log was cleared in last 24h ({})", "Журнал безопасности очищен за последние 24 часа ({1})");
add("Security event log unavailable", "Журнал безопасности недоступен");

// ── hosts, политики, UAC, ассоциации, Windows Update ──
add(
  "Hosts file redirects security, bank or account domains to another address ({})",
  "Файл hosts перенаправляет домены антивирусов, банков или учётных записей на другой адрес ({1})",
);
add("Hosts file blocks antivirus or Windows Update domains ({})", "Файл hosts блокирует домены антивирусов или Windows Update ({1})");
add("Hosts file points {} other domain(s) to fixed addresses — verify", "Файл hosts направляет на заданные адреса другие домены ({1}) — проверьте");
add(
  "No redirects or blocks of antivirus, update, bank or account domains in hosts",
  "В hosts нет перенаправлений и блокировок доменов антивирусов, обновлений, банков и учётных записей",
);
add("No system tools blocked by policy", "Политики не запрещают системные инструменты");
add("Policy blocks system tools: {}", (g) => `Политика запрещает системные инструменты: ${g[1].split(", ").map(v).join(", ")}`);
add("UAC is turned off (EnableLUA = 0)", "Контроль учётных записей (UAC) выключен (EnableLUA = 0)");
add(
  "UAC elevates administrators without asking (ConsentPromptBehaviorAdmin = 0)",
  "UAC повышает права администраторов без запроса (ConsentPromptBehaviorAdmin = 0)",
);
add(
  "UAC bypass set up in the registry: a program Windows elevates without asking will run another command",
  "В реестре подготовлен обход UAC: программа, которую Windows запускает с правами без запроса, выполнит чужую команду",
);
add(
  "Opening folders is redirected to another command in HKCU (a UAC bypass trick; some file managers do it too)",
  "Открытие папок перенаправлено на другую команду в HKCU (приём обхода UAC; так делают и некоторые файловые менеджеры)",
);
add("No tampering with UAC found", "Вмешательства в UAC не найдено");
add("No hijack of the .exe file association", "Ассоциация файлов .exe не подменена");
add(
  "The .exe file association is changed: every program start goes through another command",
  "Ассоциация файлов .exe изменена: каждый запуск программы проходит через чужую команду",
);
add(
  "DNS cache could not be read",
  "Не удалось прочитать кэш DNS",
);
add(
  "Named pipes could not be read",
  "Не удалось прочитать список именованных каналов",
);
add(
  "WMI event subscriptions could not be read",
  "Не удалось прочитать подписки WMI",
);
add(
  "BITS jobs could not be read",
  "Не удалось прочитать задания BITS",
);
add(
  "Hosts file could not be read",
  "Не удалось прочитать файл hosts",
);
add(
  "Hosts file location is changed in the registry: Windows reads it from {}",
  "Расположение файла hosts изменено в реестре: Windows читает его из {1}",
);
add(
  "Hosts file blocks bank or account domains ({}) — verify",
  "Файл hosts блокирует домены банков или учётных записей ({1}) — проверьте",
);
add(
  "Some registry keys could not be read: policies, UAC and file associations were checked only in part",
  "Часть ключей реестра не прочиталась: политики, UAC и ассоциации файлов проверены не полностью",
);
add(
  "The search for missing security updates didn't finish: their state is unknown",
  "Поиск недостающих обновлений безопасности не завершился: их состояние неизвестно",
);
add(
  "Windows has no record of a successful update check: missing security updates are unknown",
  "У Windows нет данных об успешной проверке обновлений: неизвестно, каких обновлений безопасности не хватает",
);
add("Windows Update service is disabled", "Служба Windows Update отключена");
add("Windows Update status is unavailable: the update agent didn't answer", "Состояние Windows Update неизвестно: агент обновлений не ответил");
add(
  "Windows Update last checked for updates {} days ago: the list of missing updates is out of date",
  "Windows Update последний раз искал обновления {1} дн. назад: список недостающих обновлений устарел",
);
add("Security updates are not installed ({})", "Не установлены обновления безопасности ({1})");
add("A restart is pending to finish installing updates", "Для завершения установки обновлений нужна перезагрузка");
add("No pending security updates", "Неустановленных обновлений безопасности нет");
add(
  "No pending security updates (as of the last update check on {})",
  "Неустановленных обновлений безопасности нет (по последней проверке обновлений {1})",
);

// ── Автозапуск, задания, службы, IFEO, WMI ──
add("Startup folders are empty", "Папки автозагрузки пусты");
add("Executable/script directly in Startup folder ({})", "Программа или скрипт прямо в папке автозагрузки ({1})");
add(
  "Startup shortcuts run scripts, URLs or programs from temp folders ({})",
  "Ярлыки автозагрузки запускают скрипты, ссылки или программы из временных папок ({1})",
);
add(
  "Autostart entries point to missing files in user-writable folders ({}) — any program can plant a file there",
  "Автозапуск ссылается на отсутствующие файлы в папках, открытых пользователю на запись ({1}) — любая программа может подложить туда файл",
);
add(
  "Autostart programs modified after signing ({}) — the signature no longer matches the file",
  "Программы в автозапуске изменены после подписи ({1}) — подпись больше не совпадает с файлом",
);
add("Autostart programs with deceptive file names ({})", "Программы в автозапуске с обманными именами файлов ({1})");
add("Autostart programs with names imitating system files ({})", "Программы в автозапуске с именами под системные файлы ({1})");
add("Autostart runs files downloaded from the internet ({})", "Автозапуск запускает файлы, скачанные из интернета ({1})");
add("Scheduled tasks with suspicious command lines ({})", "Задания планировщика с подозрительной командной строкой ({1})");
add("Non-standard scheduled tasks found ({})", "Найдены нестандартные задания планировщика ({1})");
add("No suspicious services found", "Подозрительных служб не найдено");
add("Suspicious services detected ({})", "Найдены подозрительные службы ({1})");
add("Winlogon Shell/Userinit are default", "Winlogon Shell/Userinit — стандартные");
add("Winlogon Shell/Userinit modified — persistence via logon process", "Winlogon Shell/Userinit изменены — закрепление через процесс входа в систему");
add("No IFEO debugger hijacks found", "Перехватов через отладчик IFEO не найдено");
add(
  "IFEO debugger hijack for {} executable(s) — arbitrary code runs instead of target",
  "Перехват через отладчик IFEO ({1}) — вместо программы запускается чужой код",
);
add("IFEO debugger set on SECURITY/ANALYSIS tool(s) ({}) — defense sabotage", "Отладчик IFEO назначен средствам защиты и анализа ({1}) — саботаж защиты");
add(
  "IFEO redirects security/analysis tool(s) to a program in Program Files ({}) — likely a Task Manager replacement, verify",
  "IFEO перенаправляет средства защиты и анализа на программу из Program Files ({1}) — скорее всего, это замена Диспетчера задач, проверьте",
);
add("IFEO taskkill entries for non-telemetry target(s) ({}) — verify", "Записи IFEO завершают программы, не связанные с телеметрией ({1}) — проверьте");
add(
  "Application Verifier DLL injected via IFEO into {} — loads on every start of the process",
  "DLL Application Verifier внедрена через IFEO в {1} — загружается при каждом запуске процесса",
);
add(
  "WMI event subscriptions detected — common persistence mechanism ({} objects)",
  "Найдены подписки на события WMI — частый способ закрепления (объектов: {1})",
);
add("No active BITS jobs", "Активных заданий BITS нет");
add(
  "BITS job(s) with non-update-CDN source ({}) — used for stealthy download/persistence",
  "Задания BITS качают не с серверов обновлений ({1}) — так скрытно скачивают файлы и закрепляются",
);
add("Per-user COM object(s) loading DLL from Temp/Downloads ({})", "COM-объекты пользователя загружают DLL из Temp/Downloads ({1})");
add("Type library {} points to a script instead of a file: {}", "Библиотека типов {1} указывает не на файл, а на скрипт: {2}");
add("Signed programs load unsigned DLLs from user-writable folders ({})", "Подписанные программы загружают неподписанные DLL из папок, открытых пользователю на запись ({1})");
add("Command pasted into the {} downloads or hides code: {}", (g) => `Команда, вставленная в ${v(g[1])}, скачивает или прячет код: ${g[2]}`);
add("Untrusted files load from rarely used autostart points ({})", "Из редких точек автозапуска загружаются файлы, которым нельзя доверять ({1})");
add("Files in rarely used autostart points need a look ({})", "Файлы в редких точках автозапуска, на которые стоит взглянуть ({1})");
add("Signed third-party files in rarely used autostart points ({})", "Подписанные сторонние файлы в редких точках автозапуска ({1})");
add("No suspicious entries in rarely used autostart points", "В редких точках автозапуска ничего подозрительного");
add("Autostart commands download or hide code ({})", "Команды автозапуска скачивают или прячут код ({1})");
add("Autostart commands need a look ({})", "Команды автозапуска, на которые стоит взглянуть ({1})");
add("Windows keeps the signed-in user's password in memory in plain text (WDigest)", "Windows хранит пароль вошедшего пользователя в памяти открытым текстом (WDigest)");
add("System proxy is a program on this computer: {}", "Системный прокси — программа на этом компьютере: {1}");
add("System proxy sends traffic through another computer: {}", "Системный прокси направляет трафик через другой компьютер: {1}");
add("Proxy settings come from a program on this computer: {}", "Настройки прокси задаёт программа на этом компьютере: {1}");
add("Proxy settings come from a script at another address: {}", "Настройки прокси задаёт скрипт по чужому адресу: {1}");
add("PowerShell history: a command downloads code and hides that it runs it: {}", "История PowerShell: команда скачивает код и прячет его запуск: {1}");
add("PowerShell history: a command from a fake verification page downloads and runs code: {}", "История PowerShell: команда с поддельной страницы проверки скачивает и запускает код: {1}");
add("PowerShell history: a command runs a web page as a program (mshta): {}", "История PowerShell: команда запускает веб-страницу как программу (mshta): {1}");
add("PowerShell history: a known installer was downloaded and run: {}", "История PowerShell: скачан и запущен известный установщик: {1}");
add("PowerShell history: a command downloads code and runs it right away: {}", "История PowerShell: команда скачивает код и сразу запускает его: {1}");
add("PowerShell history: a command hides the name of what it runs: {}", "История PowerShell: команда прячет имя того, что запускает: {1}");

// ── Процессы, драйверы, память, сеть ──
add("{} — suspicious activity detected (Risk: {}, Score: {})", "{1} — подозрительная активность (риск: {2}, баллы: {3})");
add(
  "Minor heuristic hits on {} process(es) — likely benign, review only if other alerts correlate",
  "Слабые эвристические срабатывания на процессах ({1}) — скорее всего, безобидно; смотреть, только если рядом есть другие тревоги",
);
add("Known malicious kernel driver loaded: {}", "Загружен известный вредоносный драйвер ядра: {1}");
add(
  "Known vulnerable kernel driver loaded (BYOVD): {} — legitimate tuning and monitoring tools ship some of these, but attackers load them to disable security software",
  "Загружен известный уязвимый драйвер ядра (BYOVD): {1} — такие есть в легальных утилитах настройки и мониторинга, но злоумышленники загружают их, чтобы отключить защиту",
);
add("Known malware sample (MalwareBazaar): {} — {}", "Известный образец вредоносного ПО (MalwareBazaar): {1} — {2}");
addRe(
  /^(.+) \(PID (\d+)\) — (.+?)(?: \(\+(\d+) more\))? in executable memory without a file$/s,
  (g) => `${g[1]} (PID ${g[2]}) — ${v(g[3])}${g[4] ? ` (+${g[4]} ещё)` : ""} в исполняемой памяти без файла`,
);
addRe(/^Scanned executable memory of (\d+) process\(es\), ([\d.]+) MB — (\d+) hit\(s\)(.*)$/s, (g) =>
  `Проверена исполняемая память процессов: ${g[1]}, ${g[2]} МБ — совпадений: ${g[3]}` +
  tails(g[4], [
    [/, no access to (\d+)/, ", нет доступа: $1"],
    [/, (\d+) region\(s\) not fully scanned \(timeout or error\)/, ", не до конца проверено областей: $1 (тайм-аут или ошибка)"],
  ]),
);
add(
  "Process memory checked for injected modules only: the YARA database isn't downloaded (smoky-cli update-rules)",
  "Память процессов проверена только на внедрённые модули: база YARA не скачана (кнопка — на странице «Обзор»)",
);
add("Unsigned programs pretend to be part of Windows ({})", "Программы без подписи выдают себя за часть Windows ({1})");
add("System utilities run under another name ({})", "Системные утилиты под чужим именем ({1})");
add("Programs say they are from Microsoft but aren't signed ({})", "Программы называют себя программами Microsoft, но не подписаны ({1})");
add("Renamed system utilities in protected folders ({})", "Переименованные системные утилиты в защищённых папках ({1})");
add("Unsigned Microsoft programs in Program Files ({})", "Программы Microsoft без подписи в Program Files ({1})");
add("No running or autostart programs under a false name", "Программ под чужим именем среди запущенных и в автозапуске нет");
add("Windows does not check driver signatures: any driver can be loaded into the kernel", "Windows не проверяет подпись драйверов: в ядро можно загрузить любой драйвер");
add("Test signing mode is on: Windows loads drivers signed with a home-made certificate", "Включён тестовый режим: Windows загружает драйверы, подписанные самодельным сертификатом");
add("Kernel debugging is on", "Включена отладка ядра");
add("Microsoft's vulnerable driver blocklist is turned off", "Список уязвимых драйверов Microsoft выключен");
add("Memory integrity is turned on in the settings but isn't running", "Целостность памяти включена в настройках, но не работает");
add("Memory integrity (core isolation) is off", "Целостность памяти (изоляция ядра) выключена");
add("Secure Boot is off: Windows can't rule out a changed boot loader", "Secure Boot выключен: Windows не может исключить подмену загрузчика");
add("Secure Boot isn't available on this computer", "На этом компьютере нет Secure Boot");
add("Kernel protection state could not be read", "Не удалось узнать состояние защиты ядра");
addRe(/^Kernel protection is on: (.+)$/s, (g) =>
  `Защита ядра включена: ${g[1].split(", ").map(v).join(", ")}`,
);
add("Windows protection functions are switched off inside programs ({})", "Внутри программ выключены функции защиты Windows ({1})");
add("Programs run code that didn't come from their file ({})", "Программы выполняют код не из своего файла ({1})");
add("Program code in memory differs from the files on disk ({})", "Код программ в памяти отличается от файлов на диске ({1})");
add("Programs with redirected event tracing functions ({})", "Программы с перенаправленными функциями трассировки событий ({1})");
addRe(/^Compared protection functions and program code in memory with the files: (\d+) process\(es\)(.*)$/s, (g) =>
  `Функции защиты и код программ в памяти сверены с файлами, процессов: ${g[1]}` +
  tails(g[2], [
    [/, no access to (\d+)/, ", нет доступа: $1"],
    [/, updated on disk since start and not compared: (\d+)/, ", обновились на диске после запуска и не сверены: $1"],
    [/, protection functions not checked/, ", функции защиты не проверены"],
  ]),
);
add("Process memory not scanned: {}", "Память процессов не проверена: {1}");
add("No suspicious named pipes found", "Подозрительных именованных каналов не найдено");
add("Suspicious named pipes detected — possible C2 framework ({} pipes)", "Найдены подозрительные именованные каналы — возможен фреймворк C2 (каналов: {1})");
add("No suspicious DNS entries found", "Подозрительных записей DNS не найдено");
add("DGA-like DNS entries detected — possible C2 beaconing ({} entries)", "В кэше DNS есть домены, похожие на DGA — возможна связь с сервером C2 (записей: {1})");
add("DNS cache contains known botnet C2 domains: {} ({} entries)", "В кэше DNS есть известные домены C2 ботнетов: {1} (записей: {2})");
add("{}: {} ({} connections)", (g) => `${v(g[1])}: ${g[2]} (подключений: ${g[3]})`);
add(
  "Connections and DNS were not checked against abuse.ch threat feeds: the feeds aren't downloaded (smoky-cli update-ioc)",
  "Подключения и DNS не сверены со списками угроз abuse.ch: списки не скачаны (кнопка — на странице «Обзор»)",
);
add(
  "Programs signed with a certificate that was used to sign malware (abuse.ch blocklist): {}",
  "Программы подписаны сертификатом, которым подписывали вредоносы (блок-лист abuse.ch): {1}",
);
add("Programs downloaded from known malware addresses (URLhaus): {}", "Программы скачаны с известных вредоносных адресов (URLhaus): {1}");
add(
  "Programs downloaded from sites that spread malware (URLhaus), possibly hacked ones: {}",
  "Программы скачаны с сайтов, раздававших вредоносы (URLhaus), — возможно, взломанных: {1}",
);
add("Commands use known malware addresses (URLhaus): {}", "В командах есть известные вредоносные адреса (URLhaus): {1}");
add(
  "Commands use sites that spread malware (URLhaus), possibly hacked ones: {}",
  "В командах есть сайты, раздававшие вредоносы (URLhaus), — возможно, взломанные: {1}",
);
add(
  "DNS cache contains sites that are spreading malware (URLhaus), possibly hacked ones: {}",
  "В кэше DNS есть сайты, раздающие вредоносы (URLhaus), — возможно, взломанные: {1}",
);
add("abuse.ch threat feeds are {} days old: update them (smoky-cli update-ioc)", "Спискам угроз abuse.ch {1} дн.: обновите их на странице «Обзор»");
add("No suspicious recent LOLBin executions in Prefetch", "В Prefetch нет подозрительных недавних запусков LOLBin");
add("High-risk LOLBin execution in last 24h ({} items)", "Запуски опасных LOLBin за последние 24 часа (записей: {1})");

// ── Браузеры, съёмные диски, ИИ ──
add(
  "A non-browser process has the browser's password or cookie files open: {} — infostealers read them; backup and sync tools may too",
  "Файлы паролей или cookie браузера открыты не браузером: {1} — их читают стилеры, но могут и программы резервного копирования и синхронизации",
);
add("Browser extensions installed ({})", "Установлено расширений браузера: {1}");
add("Browser extensions force-installed by policy from a non-store address ({})", "Расширения браузера принудительно установлены политикой не из магазина ({1})");
add(
  "Browser extensions force-installed by policy from the store ({}) — usually set by an administrator",
  "Расширения браузера принудительно установлены политикой из магазина ({1}) — обычно так настраивает администратор",
);
add("Browser extensions from outside the store with dangerous permissions ({})", "Расширения браузера не из магазина с опасными разрешениями ({1})");
add("Browser extensions to review: outside the store or with broad access ({})", "Расширения браузера, которые стоит проверить: не из магазина или с широким доступом ({1})");
add("Removable drives checked ({})", "Проверено съёмных дисков: {1}");
add("autorun.inf on a removable drive launches a program ({})", "autorun.inf на съёмном диске запускает программу ({1})");
add(
  "USB worm pattern: a shortcut on a removable drive runs a program from a hidden folder ({})",
  "Признак USB-червя: ярлык на съёмном диске запускает программу из скрытой папки ({1})",
);
add("Shortcuts on a removable drive run system tools or hidden files ({})", "Ярлыки на съёмном диске запускают системные утилиты или скрытые файлы ({1})");
add(
  "Text addressed to an AI assistant found in system data ({}): possible prompt injection against AI tools that read this report",
  "В данных системы найден текст, обращённый к ИИ-ассистенту ({1}): возможна prompt injection против ИИ-инструментов, которые читают этот отчёт",
);

// ── Сравнение с прошлой проверкой и защищённые файлы ──
add("Baseline created — next scan will report what changed", "Снимок системы создан — следующая проверка покажет, что изменилось");
// ── Спокойные находки (INFO) ──
add(
  "No non-standard scheduled tasks found",
  "Нестандартных заданий планировщика не найдено",
);
add(
  "Non-standard scheduled tasks with signed programs ({}) — likely updaters",
  "Нестандартные задания с подписанными программами ({1}) — скорее всего, обновления",
);
add(
  "Registry autorun entries found ({})",
  "Записи автозапуска в реестре ({1})",
);
add(
  "Autostart entries point to missing files ({}) — likely leftovers of removed software",
  "Записи автозапуска указывают на отсутствующие файлы ({1}) — скорее всего, остатки удалённых программ",
);
add(
  "IFEO taskkill on telemetry binaries ({}) — privacy tweak (O&O ShutUp10 etc.)",
  "IFEO завершает программы телеметрии ({1}) — настройка приватности (O&O ShutUp10 и подобные)",
);
add(
  "Startup folder items ({})",
  "Файлы в папках автозагрузки ({1})",
);
add(
  "PowerShell profile file(s) exist ({}) — executed on every shell start, review content",
  "Есть профили PowerShell ({1}) — они выполняются при каждом запуске, проверьте содержимое",
);
add(
  "Per-user COM registrations in HKCU ({}) — normal for Teams/OneDrive etc.",
  "COM-объекты пользователя в HKCU ({1}) — обычно для Teams, OneDrive и подобных",
);
add(
  "DNS entries in uncommon TLDs ({}) — weak signal, review if correlated",
  "Записи DNS в редких доменных зонах ({1}) — слабый признак, важен только вместе с другими",
);
add(
  "Common shell execution in last 24h: powershell/cmd ({} items)",
  "Обычные запуски powershell и cmd за сутки ({1})",
);
add(
  "No WMI event subscriptions found",
  "Подписок WMI не найдено",
);
add(
  "BITS jobs from known update CDNs ({}) — Chrome/Edge/Windows updates, normal",
  "Задания BITS с известных серверов обновлений ({1}) — Chrome, Edge, Windows, это нормально",
);
add(
  "Defender real-time protection and tamper protection are active",
  "Защита Defender в реальном времени и защита от подделки включены",
);
add(
  "No Defender exclusions configured",
  "Исключений Defender нет",
);
add(
  "Defender exclusions not checked — run as administrator",
  "Исключения Defender не проверены — запустите проверку от имени администратора",
);
add(
  "Security event log not checked — run as administrator",
  "Журнал безопасности не проверен — запустите проверку от имени администратора",
);
add(
  "No critical security events in last 24h",
  "Критичных событий безопасности за сутки нет",
);
add(
  "Top security events in last 24h ({} total)",
  "Главные события безопасности за сутки (всего {1})",
);
add(
  "Members of local Administrators group ({}) — verify the list",
  "Участники группы «Администраторы» ({1}) — проверьте список",
);
add(
  "Inbound-allow rules for programs in AppData/Public ({}) — common for messengers, verify",
  "Правила, разрешающие входящие подключения программам в AppData/Public ({1}) — обычно для мессенджеров, проверьте",
);
add(
  "No inbound-allow rules for user-writable paths",
  "Нет правил, разрешающих входящие подключения программам из папок, открытых на запись",
);

add("Scheduled tasks not checked — run as administrator", "Задания планировщика не проверены — запустите проверку от имени администратора");
add("Prefetch not checked — run as administrator", "Prefetch не проверен — запустите проверку от имени администратора");
add("Baseline comparison skipped — run as administrator", "Сравнение с прошлой проверкой пропущено — запустите проверку от имени администратора");
add("Baseline file unreadable — recreated. If you didn't touch it, that's odd.", "Снимок системы не читался и создан заново. Если вы его не трогали, это странно.");
add("No changes since last scan ({})", (g) => `С прошлой проверки (${v(g[1])}) ничего не изменилось`);
add("Changes since last scan ({}) in: {}", (g, tCat) => `Изменения с прошлой проверки (${v(g[1])}): ${g[2].split(", ").map(tCat).join(", ")}`);
add("New persistence/config items since last scan ({}): {}", (g) => `Новое в автозапуске и настройках с прошлой проверки (${v(g[1])}): ${g[2]}`);
add("File integrity baseline created: {} file(s) hashed", "Снимок защищённых файлов создан, посчитаны хэши файлов: {1}");
add(
  "File integrity state unreadable — recreated. If you didn't touch it, that's odd.",
  "Снимок защищённых файлов не читался и создан заново. Если вы его не трогали, это странно.",
);
add("No changes in {} protected file(s) since last scan ({})", (g) => `Защищённые файлы (${g[1]}) не изменились с прошлой проверки (${v(g[2])})`);
add("{} protected file(s) removed since {}", (g) => `Удалены защищённые файлы (${g[1]}) с ${v(g[2])}`);
add(
  "{} protected file(s) became unreadable since {} — changes cannot be verified",
  (g) => `Защищённые файлы (${g[1]}) перестали читаться с ${v(g[2])} — изменения не проверить`,
);
add(
  "{} protected file(s) changed since {}, all with a trusted signature ({}) — usually an update",
  (g) => `Защищённые файлы (${g[1]}) изменились с ${v(g[2])}, у всех доверенная подпись (${g[3]}) — обычно это обновление`,
);
add(
  "Accessibility program replaced with a copy of {}: {} — logon-screen backdoor",
  "Программа специальных возможностей заменена копией {1}: {2} — бэкдор на экране входа",
);
add(
  "Accessibility program {}, not trusted: {} — classic logon-screen backdoor",
  (g) => `Программа специальных возможностей ${v(g[1])} без доверенной подписи: ${g[2]} — классический бэкдор на экране входа`,
);
add(
  "Accessibility program {} with a valid signature: {} — verify it is a Windows update",
  (g) => `Программа специальных возможностей ${v(g[1])} с действительной подписью: ${g[2]} — проверьте, что это обновление Windows`,
);
/** Защищённый файл добавлен или изменён: «Driver modified, not signed: путь». */
const changed = (what: string, ru: string, tail = "", tailRu = "") =>
  addRe(new RegExp(`^${what} (added|modified)(?:, (not signed|signature: \\w+))?: (.+)${tail}$`, "s"), (g) => {
    const sig = !g[2] ? "" : g[2] === "not signed" ? ", без подписи" : `, подпись: ${g[2].slice(11)}`;
    return `${ru} ${g[1] === "added" ? "добавлен" : "изменён"}${sig}: ${g[3]}${tailRu}`;
  });
changed("Driver", "Драйвер");
changed("System binary", "Системный файл");
changed("PowerShell profile", "Профиль PowerShell");
changed("Group Policy script", "Сценарий групповой политики");
changed("Protected file", "Защищённый файл");
changed("hosts file", "Файл hosts", " — check for redirected domains", " — проверьте, нет ли перенаправленных доменов");

// ── Проверка файлов, ClamAV, MalwareBazaar, карантин ──
addRe(/^Scanned (\d+) file\(s\), ([\d.]+) MB — (\d+) detection\(s\)(.*)$/s, (g) =>
  `Проверено файлов: ${g[1]}, ${g[2]} МБ — обнаружений: ${g[3]}` +
  tails(g[4], [
    [/, (\d+) skipped/, ", пропущено: $1"],
    [/, (\d+) unchanged since the last clean check/, ", без изменений с прошлой чистой проверки: $1"],
    [/ — cancelled, results are incomplete/, " — проверка отменена, результаты неполные"],
  ]),
);
add(
  "Executables, scripts, shortcuts and ZIP archives checked against {} known malware hashes (MalwareBazaar, offline)",
  "Программы, скрипты, ярлыки и ZIP-архивы сверены с хэшами известного вредоносного ПО (MalwareBazaar, офлайн): {1}",
);
add("ClamAV also checked {} file(s): {} detection(s) — {}", "ClamAV дополнительно проверил файлов: {1}, обнаружений: {2} — {3}");
add(
  "ClamAV signatures checked by the built-in engine: {} loaded, {} not supported (logical signatures, bytecode) — {}",
  "Сигнатуры ClamAV проверены встроенным движком: загружено {1}, не поддерживается {2} (логические сигнатуры, байт-код) — {3}",
);
add("Built-in ClamAV engine unavailable, using clamd: {}", (g) => `Встроенный движок ClamAV недоступен, работает clamd: ${serviceRu(g[1])}`);
add("ClamAV failed: {}", (g) => `ClamAV не проверил файлы: ${serviceRu(g[1])}`);
add("The scan is incomplete: not everything was checked", "Проверка неполная: проверено не всё");
add("Matches in smoky's own Sigma rules ignored: {} file(s) — the rules quote signs of malware", "Пропущены совпадения в правилах Sigma самой smoky, файлов: {1} — в правилах перечислены признаки вредоносов");
add("{} match(es) ignored as known false positives (community list)", "Пропущено совпадений — известных ложных срабатываний (список сообщества): {1}");
add("{} moved to quarantine (id {})", "{1} перемещён в карантин (id {2})");
add("Failed to quarantine: {}", "Не удалось поместить в карантин: {1}");
add("{} trusted file(s) skipped", "Пропущено доверенных файлов: {1}");

// ── Журналы событий (Sigma) ──
const sigmaTail: [RegExp, string][] = [
  [/^ and 1 correlation/, ", корреляций: 1"],
  [/^ and (\d+) correlations/, ", корреляций: $1"],
];
const sigmaRest: [RegExp, string][] = [
  [/^no matches/, "совпадений нет"],
  [/^1 rule matched/, "сработало правил: 1"],
  [/^(\d+) rules matched/, "сработало правил: $1"],
  [/; computers: /, "; компьютеры: "],
  [/ and (\d+) more/, " и ещё $1"],
  [/; the Security log needs administrator rights/, "; для журнала Security нужны права администратора"],
  [/; not logged: /, "; не записываются: "],
  [/process creation \(no Sysmon, and event 4688 is not audited\)/, "запуск процессов (нет Sysmon, а аудит события 4688 выключен)"],
  [/command lines in event 4688/, "командные строки в событии 4688"],
  [/PowerShell script blocks \(only those PowerShell itself finds suspicious\)/, "блоки скриптов PowerShell (пишутся только те, что сам PowerShell считает подозрительными)"],
  [/ \(the app turns this on in Settings → Windows logging\)/, " (приложение включает это в Настройки → Журналирование Windows)"],
];
addRe(
  /^Checked (\d+) events from (\d+) event logs over (\d+) days with (\d+) Sigma rules((?: and \d+ correlations?)?) \(SigmaHQ (.+?)\): (.*)$/s,
  (g) =>
    `Проверено событий: ${g[1]} (журналов: ${g[2]}, за ${g[3]} дн.), правил Sigma: ${g[4]}${tails(g[5], sigmaTail)} (SigmaHQ ${g[6]}): ` +
    tails(g[7], sigmaRest),
);
addRe(
  /^Checked (\d+) events from (\d+) of (\d+) \.evtx files with (\d+) Sigma rules((?: and \d+ correlations?)?) \(SigmaHQ (.+?)\): (.*)$/s,
  (g) =>
    `Проверено событий: ${g[1]} (файлов .evtx: ${g[2]} из ${g[3]}), правил Sigma: ${g[4]}${tails(g[5], sigmaTail)} (SigmaHQ ${g[6]}): ` +
    tails(g[7], sigmaRest),
);
add(
  "Sigma rules are not downloaded, event logs were not checked: download them on the Overview page or with smoky-cli update-sigma",
  "Правила Sigma не скачаны, журналы событий не проверены: скачайте их на странице «Обзор»",
);
add("{} Sigma rule(s) turned off as known false positives (community list)", "Отключено правил Sigma — известных ложных срабатываний (список сообщества): {1}");

// ── Полнота проверки ──
addRe(/^Checked (\d+) of (\d+) sources(?: \((.+?)\))?(: run the check as administrator for full coverage)?$/s, (g) => {
  let s = `Проверено источников: ${g[1]} из ${g[2]}`;
  if (g[3]) {
    const parts = g[3].split(", ").map((p) =>
      tails(p, [
        [/^(\d+) partially$/, "частично: $1"],
        [/^(\d+) without access$/, "без доступа: $1"],
        [/^(\d+) failed$/, "с ошибкой: $1"],
      ]),
    );
    s += ` (${parts.join(", ")})`;
  }
  if (g[4]) s += ": для полной проверки запустите её от имени администратора";
  return s;
});

// ── Целостность самого smoky ──
add(
  "The saved list of smoky's file hashes was changed: its signature doesn't match (run smoky-cli self-check to download it again)",
  "Сохранённый список хэшей файлов smoky изменён: его подпись не сходится. Включите проверку обновлений на странице «О программе» и запустите проверку ещё раз: список скачается заново",
);
add(
  "The list of file hashes in release v{} isn't signed with smoky's key: the release may have been replaced",
  "Список хэшей файлов в релизе v{1} не подписан ключом smoky: релиз могли подменить",
);
add("smoky's own files differ from release v{}: {}", "Файлы самого smoky отличаются от релиза v{1}: {2}");
add(
  "smoky's own files were not checked: release v{} has no published file hashes",
  "Файлы самого smoky не проверены: для релиза v{1} не опубликованы хэши файлов",
);
add(
  "smoky's own files were not checked: none of the published files are next to the program",
  "Файлы самого smoky не проверены: рядом с программой нет ни одного опубликованного файла",
);
add(
  "smoky's own files were not checked: the list of published hashes isn't downloaded (turn on update checks or run smoky-cli self-check)",
  "Файлы самого smoky не проверены: список опубликованных хэшей не скачан (включите проверку обновлений на странице «О программе» и запустите проверку ещё раз)",
);
add(
  "smoky's own files were not checked: this copy is built from source, and only releases publish file hashes",
  "Файлы самого smoky не проверены: эта копия собрана из исходников, а хэши файлов публикуются только для релизов",
);
add("smoky's own files were not checked: {}", "Файлы самого smoky не проверены: {1}");
add("{} were removed since the last check", "{1}: удалены с прошлой проверки");
add("{} changed since the last check without an update", "{1}: изменились с прошлой проверки без обновления");
add("{} shrank by more than half in an update: {} → {} files", "{1}: при обновлении файлов стало меньше вдвое и более: было {2}, стало {3}");
add("No changes to smoky's files ({}) or rule packages ({})", "Файлы smoky ({1}) и пакеты правил ({2}) не изменились");
add("No changes to smoky's files ({})", "Файлы smoky ({1}) не изменились");
add("{} have a version that is older than before or dated in the future: {} → {}", "{1}: версия старше прежней или из будущего: {2} → {3}");
add("DLL files next to smoky that aren't part of release v{}: {}", "Рядом со smoky лежат DLL, которых нет в релизе v{1}: {2}");
add("No changes to smoky's rule packages ({})", "Пакеты правил ({1}) не изменились");
add(
  "User rules file {} is not applied with administrator rights — put rules.toml next to smoky.exe instead",
  "Файл правил пользователя {1} не применяется при запуске с правами администратора — положите rules.toml рядом с smoky.exe",
);
add(
  "Portable copy: smoky runs from a folder that programs without administrator rights can change. For the strongest protection of the check itself, use the installer (Program Files)",
  "Портативная копия: smoky запущен из папки, которую могут менять программы без прав администратора. Чтобы саму проверку было труднее подменить, поставьте smoky установщиком (Program Files)",
);

/** Найденный файл: «путь — правило», дальше по желанию «in …», «(+N more)»,
 *  «— signed by …». Шаблон общий, поэтому только для «File Scan» и последним. */
const DETECTION = /^(.+) — (\S+?)(?: in (.+?))?(?: \(\+(\d+) more\))?(?: — signed by (.+))?$/s;

function fill(ru: Ru, m: RegExpExecArray, tCat: (c: string) => string): string {
  const g = [...m].map((x) => x ?? "");
  return typeof ru === "function" ? ru(g, tCat) : ru.replace(/\{(\d)\}/g, (_, i: string) => g[Number(i)] ?? "");
}

/** Сообщение находки на русском; без перевода — как есть. */
export function messageRu(category: string, message: string, tCat: (c: string) => string): string {
  for (const [re, ru] of rules) {
    const m = re.exec(message);
    if (m) return fill(ru, m, tCat);
  }
  const m = category === "File Scan" ? DETECTION.exec(message) : null;
  if (m) {
    return fill(
      (g) => `${g[1]} — ${g[2]}${g[3] ? ` в ${g[3]}` : ""}${g[4] ? ` (+${g[4]} ещё)` : ""}${g[5] ? ` — подписан: ${g[5]}` : ""}`,
      m,
      tCat,
    );
  }
  return message;
}

// ── Описания правил smoky и причины пропуска файлов ──
// Описание эвристики — найденные признаки через «; »; признаки берутся из
// `rules/default.toml` (scripts.indicators, pe.capabilities) и из кода
// сканера. Описания чужих правил (YARA Forge, ClamAV) не переводятся.

const reasons: [RegExp, Ru][] = [];
const reason = (en: string, ru: Ru) => reasons.push([compile(en), ru]);
const skips: [RegExp, Ru][] = [];
const skipReason = (en: string, ru: Ru) => skips.push([compile(en), ru]);

function compile(en: string): RegExp {
  return new RegExp(`^${en.split("{}").map(esc).join("(.+?)")}$`, "s");
}

function first(list: [RegExp, Ru][], text: string): string | null {
  for (const [re, ru] of list) {
    const m = re.exec(text);
    if (m) return fill(ru, m, (c) => c);
  }
  return null;
}

// Скрипты (scripts.indicators)
reason("Macro runs by itself when the document is opened or closed", "Макрос запускается сам при открытии или закрытии документа");
reason("Macro starts programs", "Макрос запускает программы");
reason("Macro calls PowerShell, cmd or another command interpreter", "Макрос вызывает PowerShell, cmd или другой интерпретатор команд");
reason("Macro downloads data from the internet", "Макрос скачивает данные из интернета");
reason("Macro writes a program or script to disk", "Макрос записывает на диск программу или скрипт");
reason("Macro runs code in memory (Win32 API)", "Макрос выполняет код в памяти (Win32 API)");
reason("Macro hides its strings", "Макрос прячет свои строки");
reason("Macro turns off Office macro protection", "Макрос отключает защиту Office от макросов");
reason("Loads a template from a remote address when opened", "При открытии загружает шаблон с удалённого адреса");
reason("Loads a web page as an object when opened", "При открытии загружает веб-страницу как объект");
reason("Uses a Windows protocol abused to run commands (ms-msdt, search-ms)", "Использует протокол Windows, через который запускают команды (ms-msdt, search-ms)");
reason("Runs a command through DDE when opened", "При открытии выполняет команду через DDE");
reason("Contains an embedded program or script", "Содержит вложенную программу или скрипт");
reason("Embedded object loads by itself when the document is opened", "Вложенный объект загружается сам при открытии документа");
reason("Excel 4.0 macro runs by itself when the workbook is opened", "Макрос Excel 4.0 запускается сам при открытии книги");
reason("Excel 4.0 macro starts programs or calls Windows functions", "Макрос Excel 4.0 запускает программы или вызывает функции Windows");
reason("Opening the document starts a program", "Открытие документа запускает программу");
reason("Opening the document downloads and saves a file", "Открытие документа скачивает и сохраняет файл");
reason("Opening the document runs code in memory", "Открытие документа выполняет код в памяти");
reason("Opening the workbook starts a program", "Открытие книги запускает программу");
reason("Starts a program or opens a file on the computer", "Запускает программу или открывает файл на компьютере");
reason("The program is a command interpreter or an executable file", "Запускается интерпретатор команд или исполняемый файл");
reason("Acts by itself when opened", "Выполняет действие сам при открытии");
reason("JavaScript opens an attached file", "JavaScript открывает вложенный файл");
reason("JavaScript calls functions known from Adobe Reader exploits", "JavaScript вызывает функции, известные по эксплойтам для Adobe Reader");
reason("JavaScript decodes and runs hidden code", "JavaScript декодирует и выполняет спрятанный код");
reason("Contains an attached program or script", "Содержит прикреплённую программу или скрипт");
reason("Hidden code runs when the document is opened", "Спрятанный код выполняется при открытии документа");
reason("A program saved with the .{} extension", "Программа, сохранённая с расширением .{1}");
reason("A program is hidden inside this file at offset {}", "Внутри файла спрятана программа (смещение {1})");
reason("Downloads data from the internet", "Скачивает данные из интернета");
reason("Runs code built at run time (Invoke-Expression, eval)", "Выполняет код, собранный во время работы (Invoke-Expression, eval)");
reason("Decodes Base64 or embedded encoded data", "Декодирует Base64 или встроенные закодированные данные");
reason("Loads code into memory (reflection, Win32 API)", "Загружает код в память (reflection, Win32 API)");
reason("Tampers with AMSI (antivirus script scanning)", "Вмешивается в AMSI (проверку скриптов антивирусом)");
reason("Disables Microsoft Defender or adds exclusions", "Отключает Microsoft Defender или добавляет исключения");
reason("Deletes shadow copies or disables recovery", "Удаляет теневые копии или отключает восстановление");
reason("Mentions credential dumping (Mimikatz, LSASS, SAM)", "Упоминает кражу учётных данных (Mimikatz, LSASS, SAM)");
reason("Starts hidden windows", "Запускает скрытые окна");
reason("Builds strings from character codes (obfuscation)", "Собирает строки из кодов символов (обфускация)");
reason(
  "Runs decoded or character-built code (eval of atob/unescape/fromCharCode)",
  "Выполняет декодированный или собранный из символов код (eval от atob/unescape/fromCharCode)",
);
reason("Sets up autostart (Run key, scheduled task, Startup folder)", "Настраивает автозапуск (ключ Run, задание планировщика, папка автозагрузки)");
reason("Starts programs", "Запускает программы");
reason("Deletes itself after running", "Удаляет себя после запуска");
reason("Downloads and runs code in memory", "Скачивает и выполняет код в памяти");
reason("Decodes and runs hidden code", "Декодирует и выполняет скрытый код");
reason("Downloads and loads code into memory", "Скачивает и загружает код в память");
reason("Downloads and starts a program", "Скачивает и запускает программу");
// Ярлыки
reason("Shortcut launches a command interpreter with arguments", "Ярлык запускает интерпретатор команд с аргументами");
reason("Interpreter window is minimized and not activated", "Окно интерпретатора свёрнуто и не активируется");
reason("Arguments are padded with whitespace to hide the command", "Аргументы дополнены пробелами, чтобы спрятать команду");
// Программы (PE и pe.capabilities)
reason("Malformed import table", "Повреждённая таблица импорта");
reason("Packed or protected: {}", "Упакован или защищён: {1}");
reason("Writable and executable section: {}", "Секция доступна на запись и исполнение: {1}");
reason("Entry point outside of all sections", "Точка входа вне всех секций");
reason("Entry point in non-code section {}", "Точка входа в секции без кода {1}");
reason("Code appended to an ordinary program in the last section {}: a sign of a file virus", "Код, дописанный в последнюю секцию {1} обычной программы: признак файлового вируса");
reason("Entry point in the last section {}", "Точка входа в последней секции {1}");
reason("High-entropy code section: {}", "Секция кода с высокой энтропией: {1}");
reason("Large encrypted or compressed overlay: {} KB, entropy {}", "Большой зашифрованный или сжатый оверлей: {1} КБ, энтропия {2}");
reason("Tiny import table ({} functions) resolving APIs at run time", "Крошечная таблица импорта (функций: {1}), API ищутся во время работы");
reason("Process injection APIs (alloc + write + remote thread/APC)", "API внедрения в процесс (выделение + запись + удалённый поток/APC)");
reason("Process hollowing APIs (unmap + set context + resume)", "API подмены процесса (unmap + set context + resume)");
reason(
  "Keylogger APIs (low-level keyboard hook + foreground window + key translation)",
  "API кейлоггера (низкоуровневый перехват клавиатуры + активное окно + перевод клавиш)",
);
reason("Process memory dump API (MiniDumpWriteDump) with process access", "API дампа памяти процесса (MiniDumpWriteDump) с доступом к процессам");
reason("Ransomware shape (crypto + file enumeration + move or delete)", "Набор API шифровальщика (криптография + перебор файлов + перемещение или удаление)");
reason("Several anti-debugging checks", "Несколько проверок на отладчик");
// Имена файлов
reason("Right-to-left override character in file name ({})", "Символ смены направления текста (RLO) в имени файла ({1})");
reason("Double extension: .{} disguised as .{}", "Двойное расширение: .{1} под видом .{2}");
// Готовые описания
reason(
  "Known malware sample: the file's SHA-256 is in the MalwareBazaar database",
  "Известный образец вредоносного ПО: SHA-256 файла есть в базе MalwareBazaar",
);
reason(
  "Signed with a certificate from the abuse.ch blocklist, used to sign malware: {}",
  "Подписан сертификатом из блок-листа abuse.ch, которым подписывали вредоносы: {1}",
);
reason("Downloaded from a known malware address (URLhaus): {}", "Скачан с известного вредоносного адреса (URLhaus): {1}");
reason(
  "Downloaded from a site that spread malware (URLhaus), possibly a hacked one: {}",
  "Скачан с сайта, раздававшего вредоносы (URLhaus), — возможно, взломанного: {1}",
);
reason(
  "Signed, but the file was modified after signing: the signature no longer matches the file",
  "Подписан, но файл изменён после подписи: подпись больше не совпадает с файлом",
);
reason(
  "Executable module (PE image) in private executable memory, not backed by a file ({} region(s)): a sign of code injection",
  "Исполняемый модуль (PE-образ) в частной исполняемой памяти без файла (областей: {1}): признак внедрения кода",
);
reason(
  ".NET assemblies in private executable memory, not backed by a file ({} region(s)), in a .NET program: this is how .NET programs load libraries bundled into their exe (Costura and the like), and also how some loaders run code from memory",
  "Сборки .NET в частной исполняемой памяти без файла (областей: {1}) у программы .NET: так .NET-программы загружают библиотеки, вшитые в свой exe (Costura и подобные), но так же запускают код из памяти и некоторые загрузчики",
);

/** Описание совпадения на русском: только правила самого smoky. */
export function descriptionRu(rule: string, description: string): string {
  if (!rule.startsWith("SMOKY_")) return description;
  // Признаки через «; » переводятся по одному: шаблон с подстановкой
  // захватил бы всю строку. Ярлык: «признаки. Runs: команда»
  const runs = description.indexOf(". Runs: ");
  const head = runs >= 0 ? description.slice(0, runs) : description;
  const parts = head.split("; ").map((p) => first(reasons, p) ?? p);
  return parts.join("; ") + (runs >= 0 ? `. Запускает: ${description.slice(runs + 8)}` : "");
}

skipReason("link not followed", "ссылка не открывалась");
skipReason("larger than {} MB", "больше {1} МБ");
skipReason("internal error while checking the file", "внутренняя ошибка при проверке файла");
skipReason("scan timed out", "проверка не уложилась во время");
skipReason("encrypted entry", "зашифрованный файл");
skipReason("unpacked size over {} MB", "после распаковки больше {1} МБ");
skipReason("compression ratio {}:1 — possible zip bomb", "степень сжатия {1}:1 — возможно, zip-бомба");
skipReason("real unpacked size is larger than declared", "после распаковки больше, чем заявлено в архиве");
skipReason("nested archive deeper than {}", "вложенный архив глубже {1} уровней");
skipReason("nested archive: {}", "вложенный архив: {1}");
skipReason("archive contents not checked: {}", "содержимое архива не проверено: {1}");
skipReason(
  "too large for heuristics: some parts were checked by signatures only",
  "слишком большой для эвристик: часть содержимого проверена только сигнатурами",
);
skipReason("in archive: {} entr(ies) timed out", "в архиве: не уложились во время файлов — {1}");

// ── Ход загрузок и ошибки служб ──
// Бэкенд отдаёт их окну по-английски (`use_english_texts` в smoky-scanner),
// командной строке — по-русски.

const services: [RegExp, Ru][] = [];
const service = (en: string, ru: Ru) => services.push([compile(en), ru]);
service("IOC: ThreatFox, URLhaus, CSCB and MalwareBazaar skipped, no abuse.ch key", "ThreatFox, URLhaus, CSCB и MalwareBazaar пропущены: нет ключа abuse.ch");
service(
  "IOC: abuse.ch rejected the key. Check the Auth-Key in the smoky settings (Online check)",
  "abuse.ch не принял ключ. Проверьте Auth-Key в настройках («Онлайн-проверка»)",
);
service(
  "IOC: abuse.ch asks to wait: the lists were downloaded too often. The previous lists are kept",
  "abuse.ch просит подождать: списки скачивали слишком часто. Прежние списки сохранены",
);
service("IOC: {}: error: {}", (g) => `${g[1]}: ошибка: ${serviceRu(g[2])}`);
service("IOC: {}: {} indicators", "{1}: индикаторов — {2}");
service("IOC: {}...", "Скачиваю {1}…");
service("IOC: {}", (g) => serviceRu(g[1]));
service("{} is already the latest version, nothing to download", "Уже последняя версия ({1}), скачивать нечего");
service("Downloading {}...", "Скачиваю {1}…");
service("Downloading {}: {} of {} MB", "Скачиваю {1}: {2} из {3} МБ");
service("Downloading {}: {} MB", "Скачиваю {1}: {2} МБ");
service("SHA-256 matches the one published in the release", "SHA-256 совпадает с опубликованным в релизе");
service("The release publishes no SHA-256, checking with reference files", "В релизе нет SHA-256, проверяю на контрольных файлах");
service("Compiling the rules...", "Компилирую правила…");
service("Sigma rules installed: {}", "Установлено правил Sigma: {1}");
service("network: {}", (g) => `ошибка сети: ${serviceRu(g[1])}`);
service("archive: {}", (g) => `ошибка в архиве: ${serviceRu(g[1])}`);
service("integrity: {}", (g) => `проверка целостности не пройдена: ${serviceRu(g[1])}`);
service("unknown package {}: expected core, extended, full", "неизвестный пакет {1}: допустимы core, extended, full");
service("{} is missing", "нет файла {1}");
service("package {} is older than the installed {} — refusing to roll back", "пакет {1} старше установленного {2}, старая версия не ставится");
service("package flags core Windows files: {}", "правила срабатывают на системные файлы Windows: {1}");
service("{}: sha256 {}, published {}", "{1}: SHA-256 {2}, а опубликован {3}");
service("{}: release {} publishes no SHA-256", "{1}: в релизе {2} нет SHA-256");
service("{}: the download kept breaking off ({} of {} bytes)", "{1}: загрузка обрывается ({2} из {3} байт)");
service("{}: the file is too large", "{1}: файл слишком большой");
service("only {} hashes in the download, the previous list is kept", "в загрузке только {1} хэшей, оставлен прежний список");
service("the abuse.ch key has unexpected characters", "в ключе abuse.ch недопустимые символы");
service("no addresses in the download", "в загрузке нет адресов");
service("invalid report id: {}", "неверный номер отчёта: {1}");
service("MalwareBazaar: unexpected answer", "MalwareBazaar: непонятный ответ");
service("report is too large", "отчёт слишком большой");
service("no answer", "нет ответа");
// ClamAV
service(
  "the ClamAV database is not downloaded yet: Settings → ClamAV → Download database (or smoky-cli update-clamav)",
  "база ClamAV ещё не скачана («Настройки → ClamAV»)",
);
service(
  "{} was not started: smoky runs as administrator, and programs without administrator rights can change this file. Run smoky without administrator rights or install ClamAV into Program Files",
  "{1} не запущен: smoky работает с правами администратора, а этот файл могут изменить программы без прав. Запустите smoky без прав администратора или установите ClamAV в Program Files",
);
service("clamscan failed", "clamscan завершился с ошибкой");
service("no rule could be compiled: {}", (g) => `ни одно правило не собралось: ${serviceRu(g[1])}`);
service("no rule files", "нет файлов правил");
service("{}: the folder was replaced with a link", "{1}: папку подменили ссылкой");
service("ClamAV database is not downloaded", "база ClamAV не скачана");
service("{}: ClamAV is not bundled here", "{1}: в этой копии нет ClamAV");
service("no free local port: {}", "нет свободного локального порта: {1}");
service("clamd did not load its database in {} s", "clamd не загрузил базу за {1} с");
service("clamd exited ({})", "clamd завершился ({1})");
service("clamd exited ({}) {}", "clamd завершился ({1}): {2}");
service("freshclam exited with {}", "freshclam завершился с кодом {1}");
service("{}: not clamscan", "{1}: это не clamscan");
service("clamscan reported detections that could not be parsed", "clamscan сообщил о находках, но разобрать их не удалось");
service(
  "{} — the ClamAV CDN refused the download (region block or rate limit): set a proxy in Settings → Network",
  "{1} — сервер ClamAV отказал в загрузке (блокировка по стране или слишком частые запросы): задайте прокси в «Настройки → Сеть»",
);
// Общее: код ответа и адрес перед ошибкой
service("http status: {}", "сервер ответил кодом {1}");
services.push([/^(https?:\/\/\S+): (.+)$/s, (g) => `${g[1]}: ${serviceRu(g[2])}`]);

/** Строка хода или ошибка на русском; без перевода — как есть. */
export function serviceRu(text: string): string {
  return first(services, text) ?? text;
}

/** Английский текст для окна: в установленной копии нет smoky-cli, вместо
 *  команды называем страницу. В отчётах и командной строке текст прежний. */
export function messageWindow(text: string): string {
  if (!text.includes("smoky-cli")) return text;
  return text
    .replace(/ \(or smoky-cli [\w-]+\)/g, "")
    .replace(/ or with smoky-cli [\w-]+/g, "")
    .replace(/ \(smoky-cli update-(?:rules|ioc|sigma)\)/g, " (update on the Overview page)")
    .replace(
      /\(turn on update checks or run smoky-cli self-check\)/g,
      "(turn on update checks on the About page and run the check again)",
    )
    .replace(
      /\(run smoky-cli self-check to download it again\)/g,
      "(turn on update checks on the About page and run the check again to download it)",
    );
}

/** Причина пропуска файла на русском; ошибки системы — как есть. */
export function skipReasonRu(text: string): string {
  const m = /^in archive: (.*)$/s.exec(text);
  if (m && !/ entr\(ies\) timed out$/.test(text)) return `в архиве: ${skipReasonRu(m[1])}`;
  return first(skips, text) ?? text;
}
