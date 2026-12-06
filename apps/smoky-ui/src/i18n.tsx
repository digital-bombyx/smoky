// Простая локализация: русский и английский, выбор сохраняется.
import { createContext, useContext, useState, type ReactNode } from "react";

export type Lang = "en" | "ru";

const en = {
  "nav.overview": "Overview",
  "nav.triage": "System triage",
  "nav.scan": "File scan",
  "nav.quarantine": "Quarantine",
  "nav.reports": "Reports",
  "nav.about": "About",

  "admin.yes": "Administrator",

  "sev.ALERT": "Alert",
  "sev.WARN": "Warning",
  "sev.INFO": "Info",

  "overview.title": "Overview",
  "overview.subtitle": "Check the system and files whenever you need. Always-on protection stays with Microsoft Defender.",
  "overview.triage.title": "System triage",
  "overview.triage.text": "Processes, network, persistence, event logs and security settings, mapped to MITRE ATT&CK.",
  "overview.scan.title": "File scan",
  "overview.scan.text": "Check files and folders with YARA signatures from YARA Forge.",
  "overview.lastTriage": "Last triage",
  "overview.lastScan": "Last file scan",
  "overview.never": "Never run",
  "overview.db": "Signature database",
  "overview.quarantine": "Quarantine",
  "overview.open": "Open",
  "overview.run": "Run",

  "db.builtin": "Not downloaded — built-in rules only",
  "db.rules": "rules",
  "db.staleMissing": "The signature database isn't downloaded: only the built-in rules work.",
  "db.staleOld": "The signature database was downloaded {days} days ago, YARA Forge has probably released a newer one.",
  "db.updateNow": "Update",
  "rep.check": "Check hashes online",
  "rep.again": "Check again",
  "rep.privacy": "Only SHA-256 is sent, the files stay here.",
  "rep.noKeys": "Add a free MalwareBazaar or VirusTotal key in About to check the hashes of what was found online.",
  "rep.clean": "no engine detects it",
  "rep.notFound": "unknown hash",
  "rep.firstSeen": "first seen",
  "about.rep": "Hash reputation",
  "about.repMb": "MalwareBazaar Auth-Key",
  "about.repVt": "VirusTotal API key",
  "about.repAuto": "Check hashes automatically after a file scan",
  "about.repHint": "Keys are free. Only SHA-256 of found files is sent; keys are stored in settings.json in the data folder.",
  "about.save": "Save",
  "about.saved": "Saved",
  "about.clamUse": "Also scan files with ClamAV",
  "about.clamMissing": "ClamAV not found. Install it and run freshclam to download its database:",
  "about.clamPath": "Path to clamscan.exe (empty: look in Program Files and PATH)",
  "about.clamCheck": "Find",
  "about.clamHint": "smoky runs clamscan as a separate program after YARA. It is slower: ClamAV loads its database on every scan. Keep its database fresh with freshclam.",
  "scan.clamLoading": "ClamAV is loading its database…",
  "about.ai": "AI assistant",
  "about.aiDesktop": "Connect to Claude Desktop (MCP)",
  "about.aiNoDesktop": "Claude Desktop isn't installed:",
  "about.aiRestart": "Done. Restart Claude Desktop, then ask it, for example: \"look at my latest smoky triage\".",
  "about.aiCopy": "Copy for Claude Code",
  "about.aiCopied": "Copied: run it in a terminal.",
  "about.aiHint": "Claude can read reports and quarantine and scan files, but can't delete, restore or change anything. Findings you ask about are sent to the AI provider: they contain command lines, paths and user names.",
  "db.update": "Update database",
  "db.updating": "Updating…",
  "db.package": "Package",
  "db.loading": "Loading database…",
  "db.core": "core — fewer false positives",
  "db.extended": "extended — more rules",
  "db.full": "full — all rules, more noise",

  "triage.title": "System triage",
  "triage.subtitle": "A snapshot of the system checked by heuristics. Takes about a minute.",
  "triage.run": "Start triage",
  "triage.running": "Running…",
  "triage.uac": "Windows will ask for administrator rights: triage needs them to see every process, service and the security log.",
  "triage.noBaseline": "Don't compare with the previous run",
  "triage.done": "Triage finished",

  "scan.title": "File scan",
  "scan.subtitle": "Pick files or folders, or drop them onto the window.",
  "scan.addFiles": "Add files",
  "scan.addFolder": "Add folder",
  "scan.clear": "Clear",
  "scan.start": "Start scan",
  "scan.cancel": "Cancel",
  "scan.quarantine": "Move files with an alert to quarantine",
  "scan.empty": "Drag files and folders here or use the buttons above",
  "scan.dropAdmin": "Windows blocks dragging from Explorer into a program running as administrator, so use the buttons.",
  "scan.drop": "Drop files here",
  "scan.scanned": "Scanned",
  "scan.skipped": "skipped",
  "scan.cancelled": "Cancelled — results are incomplete",
  "scan.clean": "No threats found",
  "scan.detections": "Detections",
  "scan.toQuarantine": "Quarantine",
  "scan.quarantined": "In quarantine",
  "scan.signedBy": "Signed by",
  "scan.unsigned": "Not signed",

  "findings.empty": "No findings",
  "findings.filterAll": "All",
  "findings.details": "Details",
  "findings.showReport": "Show report file",

  "q.title": "Quarantine",
  "q.subtitle": "Isolated files are stored altered so they can't be run by accident.",
  "q.empty": "Quarantine is empty",
  "q.restore": "Restore",
  "q.delete": "Delete",
  "q.confirmDelete": "Delete permanently? This can't be undone.",
  "q.restored": "Restored to",

  "reports.title": "Reports",
  "reports.subtitle": "Every check is saved as scan.json.",
  "reports.empty": "No reports yet",
  "reports.triage": "System triage",
  "reports.fileScan": "File scan",
  "reports.back": "Back to list",

  "about.title": "About",
  "about.text": "Open-source antivirus for Windows: system triage and file scanning whenever you need them, while Defender keeps the always-on protection.",
  "about.license": "License",
  "about.dataDir": "Data folder",
  "about.portable": "Portable mode",
  "about.installed": "Installed mode",
  "about.thanks": "Built with",
  "about.language": "Language",
  "about.shell": "Explorer",
  "about.shellItem": "\"Scan with smoky\" in the context menu of files and folders",
  "about.shellOther": "The menu item launches another copy of smoky. Turn it on again to point it here.",
  "about.shellHint": "On Windows 11 it is under \"Show more options\".",

  "common.error": "Error",
  "common.retry": "Retry",
  "common.yes": "Yes",
  "common.no": "No",
};

type Key = keyof typeof en;

const ru: Record<Key, string> = {
  "nav.overview": "Обзор",
  "nav.triage": "Триаж системы",
  "nav.scan": "Проверка файлов",
  "nav.quarantine": "Карантин",
  "nav.reports": "Отчёты",
  "nav.about": "О программе",

  "admin.yes": "Администратор",

  "sev.ALERT": "Тревога",
  "sev.WARN": "Внимание",
  "sev.INFO": "Инфо",

  "overview.title": "Обзор",
  "overview.subtitle": "Проверяйте систему и файлы, когда нужно. Постоянную защиту оставляем Microsoft Defender.",
  "overview.triage.title": "Триаж системы",
  "overview.triage.text": "Процессы, сеть, закрепление, журналы и настройки защиты с привязкой к MITRE ATT&CK.",
  "overview.scan.title": "Проверка файлов",
  "overview.scan.text": "Проверить файлы и папки сигнатурами YARA из YARA Forge.",
  "overview.lastTriage": "Последний триаж",
  "overview.lastScan": "Последняя проверка",
  "overview.never": "Ещё не запускался",
  "overview.db": "База сигнатур",
  "overview.quarantine": "Карантин",
  "overview.open": "Открыть",
  "overview.run": "Запустить",

  "db.builtin": "Не скачана — только встроенные правила",
  "db.rules": "правил",
  "db.staleMissing": "База сигнатур не скачана: работают только встроенные правила.",
  "db.staleOld": "База сигнатур скачана {days} дн. назад, у YARA Forge наверняка есть свежее.",
  "db.updateNow": "Обновить",
  "rep.check": "Проверить хэши онлайн",
  "rep.again": "Проверить ещё раз",
  "rep.privacy": "Отправляется только SHA-256, файлы остаются здесь.",
  "rep.noKeys": "Добавьте бесплатный ключ MalwareBazaar или VirusTotal в «О программе», чтобы проверять хэши найденного онлайн.",
  "rep.clean": "ни один антивирус не детектит",
  "rep.notFound": "хэш неизвестен",
  "rep.firstSeen": "впервые",
  "about.rep": "Репутация хэшей",
  "about.repMb": "Auth-Key MalwareBazaar",
  "about.repVt": "Ключ API VirusTotal",
  "about.repAuto": "Проверять хэши сразу после проверки файлов",
  "about.repHint": "Ключи бесплатные. Отправляется только SHA-256 найденного, ключи хранятся в settings.json в папке данных.",
  "about.save": "Сохранить",
  "about.saved": "Сохранено",
  "about.clamUse": "Проверять файлы ещё и ClamAV",
  "about.clamMissing": "ClamAV не найден. Установите его и запустите freshclam, чтобы скачать базу:",
  "about.clamPath": "Путь к clamscan.exe (пусто — искать в Program Files и PATH)",
  "about.clamCheck": "Найти",
  "about.clamHint": "smoky запускает clamscan отдельной программой после YARA. Это медленнее: ClamAV загружает базу при каждой проверке. Базу ClamAV обновляет freshclam.",
  "scan.clamLoading": "ClamAV загружает базу…",
  "about.ai": "ИИ-ассистент",
  "about.aiDesktop": "Подключить к Claude Desktop (MCP)",
  "about.aiNoDesktop": "Claude Desktop не установлен:",
  "about.aiRestart": "Готово. Перезапустите Claude Desktop и спросите, например: «посмотри мой последний триаж smoky».",
  "about.aiCopy": "Скопировать для Claude Code",
  "about.aiCopied": "Скопировано: выполните в терминале.",
  "about.aiHint": "Claude сможет читать отчёты и карантин и проверять файлы, но не сможет ничего удалить, восстановить или изменить. Находки, о которых вы спросите, уходят ИИ-провайдеру: в них командные строки, пути и имена пользователей.",
  "db.update": "Обновить базу",
  "db.updating": "Обновляю…",
  "db.package": "Пакет",
  "db.loading": "Загружаю базу…",
  "db.core": "core — меньше ложных срабатываний",
  "db.extended": "extended — больше правил",
  "db.full": "full — все правила, больше шума",

  "triage.title": "Триаж системы",
  "triage.subtitle": "Снимок системы, проверенный эвристиками. Около минуты.",
  "triage.run": "Запустить триаж",
  "triage.running": "Идёт проверка…",
  "triage.uac": "Windows спросит права администратора: без них триаж не увидит часть процессов, служб и журнал безопасности.",
  "triage.noBaseline": "Не сравнивать с прошлым запуском",
  "triage.done": "Триаж завершён",

  "scan.title": "Проверка файлов",
  "scan.subtitle": "Выберите файлы или папки либо перетащите их в окно.",
  "scan.addFiles": "Добавить файлы",
  "scan.addFolder": "Добавить папку",
  "scan.clear": "Очистить",
  "scan.start": "Начать проверку",
  "scan.cancel": "Отменить",
  "scan.quarantine": "Помещать файлы с тревогой в карантин",
  "scan.empty": "Перетащите сюда файлы и папки или выберите их кнопками выше",
  "scan.dropAdmin": "Windows не даёт перетаскивать из проводника в программу, запущенную от администратора, поэтому пользуйтесь кнопками.",
  "scan.drop": "Отпустите файлы здесь",
  "scan.scanned": "Проверено",
  "scan.skipped": "пропущено",
  "scan.cancelled": "Отменено — результаты неполные",
  "scan.clean": "Угроз не найдено",
  "scan.detections": "Находки",
  "scan.toQuarantine": "В карантин",
  "scan.quarantined": "В карантине",
  "scan.signedBy": "Подписан",
  "scan.unsigned": "Не подписан",

  "findings.empty": "Находок нет",
  "findings.filterAll": "Все",
  "findings.details": "Подробнее",
  "findings.showReport": "Показать файл отчёта",

  "q.title": "Карантин",
  "q.subtitle": "Изолированные файлы хранятся в изменённом виде — их нельзя случайно запустить.",
  "q.empty": "Карантин пуст",
  "q.restore": "Восстановить",
  "q.delete": "Удалить",
  "q.confirmDelete": "Удалить насовсем? Это нельзя отменить.",
  "q.restored": "Восстановлен в",

  "reports.title": "Отчёты",
  "reports.subtitle": "Каждая проверка сохраняется в scan.json.",
  "reports.empty": "Отчётов пока нет",
  "reports.triage": "Триаж системы",
  "reports.fileScan": "Проверка файлов",
  "reports.back": "К списку",

  "about.title": "О программе",
  "about.text": "Антивирус для Windows с открытым исходным кодом: триаж системы и проверка файлов, когда нужно, а постоянную защиту оставляем Defender.",
  "about.license": "Лицензия",
  "about.dataDir": "Папка данных",
  "about.portable": "Портативный режим",
  "about.installed": "Установленный режим",
  "about.thanks": "Сделано на",
  "about.language": "Язык",
  "about.shell": "Проводник",
  "about.shellItem": "«Проверить в smoky» в контекстном меню файлов и папок",
  "about.shellOther": "Пункт меню запускает другую копию smoky. Включите его заново, чтобы он открывал эту.",
  "about.shellHint": "В Windows 11 он в «Показать дополнительные параметры».",

  "common.error": "Ошибка",
  "common.retry": "Повторить",
  "common.yes": "Да",
  "common.no": "Нет",
};

const dicts: Record<Lang, Record<Key, string>> = { en, ru };

function initialLang(): Lang {
  const saved = localStorage.getItem("smoky.lang");
  if (saved === "en" || saved === "ru") return saved;
  return navigator.language.toLowerCase().startsWith("ru") ? "ru" : "en";
}

interface I18n {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (k: Key) => string;
}

const Ctx = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang);
  const setLang = (l: Lang) => {
    localStorage.setItem("smoky.lang", l);
    setLangState(l);
  };
  const t = (k: Key) => dicts[lang][k] ?? en[k];
  return <Ctx.Provider value={{ lang, setLang, t }}>{children}</Ctx.Provider>;
}

export function useI18n(): I18n {
  const c = useContext(Ctx);
  if (!c) throw new Error("I18nProvider missing");
  return c;
}

export function formatDate(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(lang === "ru" ? "ru-RU" : "en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** "file"/"files" in English, файл/файла/файлов in Russian. */
export function filesWord(n: number, lang: Lang): string {
  if (lang === "en") return n === 1 ? "file" : "files";
  const m10 = n % 10;
  const m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return "файл";
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return "файла";
  return "файлов";
}
