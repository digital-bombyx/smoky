// Команды бэкенда (src-tauri/src/commands.rs) и их типы.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Severity = "INFO" | "WARN" | "ALERT";

export interface Finding {
  time: string;
  category: string;
  severity: Severity;
  message: string;
  mitre?: string[];
  data?: unknown;
}

/** Сведения «всё в порядке», которые не начинаются с «No ». */
const ALL_CLEAR = new Set([
  "RDP is disabled",
  "Startup folders are empty",
  "Winlogon Shell/Userinit are default",
  "All Windows Firewall profiles enabled",
  "Defender real-time protection and tamper protection are active",
]);

/** Сведение «ничего не найдено» («No suspicious services found», «RDP is
 *  disabled» и подобные): проверка прошла впустую, читать там нечего. */
export function isNothingFound(f: Finding): boolean {
  return f.severity === "INFO" && (f.message.startsWith("No ") || ALL_CLEAR.has(f.message));
}

/** Находки в прежнем порядке, но «ничего не найдено» — в самом конце. */
export function nothingFoundLast(findings: Finding[]): Finding[] {
  return [...findings.filter((f) => !isNothingFound(f)), ...findings.filter(isNothingFound)];
}

export interface Report {
  smoky_version: string;
  /** Что проверяли (проверка файлов). */
  targets?: string[];
  started: string;
  finished: string;
  system: {
    computer_name: string;
    os: string;
    domain: string;
    current_user: string;
    uptime_secs: number;
    is_admin: boolean;
  };
  findings: Finding[];
}

export interface AppInfo {
  version: string;
  is_admin: boolean;
  portable: boolean;
  data_dir: string;
  computer_name: string;
  os: string;
  user: string;
}

export interface DbInfo {
  builtin_only: boolean;
  package: string | null;
  version: string | null;
  downloaded: string | null;
  rule_count: number;
  skipped_rules: number;
  dir: string;
  age_days: number | null;
  /** Когда последний раз узнавали про новую версию (или скачали её). */
  checked: string | null;
  stale: boolean;
  ioc: IocStatus;
}

/** Списки угроз abuse.ch: обновляются вместе с правилами YARA или отдельно. */
export interface IocStatus {
  /** null — не скачаны. */
  updated: string | null;
  attempted: string | null;
  sources: { name: string; count: number; error?: string }[];
  /** Причины ошибок: ключ не принят, скачивали слишком часто. */
  problems: ("key" | "wait")[];
}

/** Триаж системы, проверка файлов, файлы журналов `.evtx`. */
export type ReportKind = "triage" | "file_scan" | "log_scan";

export interface RunResult {
  report: Report;
  report_id: string;
  report_path: string;
}

export interface ScanResult extends RunResult {
  files_scanned: number;
  bytes_scanned: number;
  skipped: number;
  cancelled: boolean;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  sha256: string;
  size: number;
  quarantined_at: string;
  detections: string[];
}

export interface ReportEntry {
  id: string;
  kind: ReportKind;
  path: string;
  started: string;
  targets: string[];
  alerts: number;
  warns: number;
  infos: number;
  /** Проверку отменили. */
  cancelled: boolean;
  /** Проверено не всё (в том числе отмена). */
  incomplete: boolean;
  /** Сколько из alerts и warns уже разобрано: доверенные и файлы в карантине. */
  handled_alerts: number;
  handled_warns: number;
  /** Сколько из warns — сбои самой проверки, а не находки. */
  failures: number;
}

/** Найденный сканером файл — `data` у находки категории «File Scan». */
export interface Detection {
  path: string;
  size: number;
  sha256: string;
  severity: Severity;
  matches: {
    rule: string;
    namespace: string;
    description: string;
    author: string;
    score: number;
    reference?: string;
    /** Где внутри архива сработало; нет — сам файл. */
    location?: string;
  }[];
  signature?: { status: string; signer: string; trusted: boolean; blocklisted?: string };
  /** Пометка «скачано из интернета» (Zone.Identifier). */
  zone?: { zone_id: number; host_url?: string; referrer_url?: string };
}

export interface TriageProgress {
  step: number;
  total: number;
  what: string;
}

export interface ScanProgress {
  /** "YARA", затем "ClamAV" */
  engine: string;
  done: number;
  total: number;
  file: string;
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  dbInfo: () => invoke<DbInfo>("db_info"),
  /** Правила YARA и списки abuse.ch; pkg "" — только списки. */
  updateRules: (pkg: string) => invoke<DbInfo>("update_rules", { package: pkg }),
  runTriage: (noBaseline = false) => invoke<RunResult>("run_triage", { noBaseline }),
  cancelTriage: () => invoke<void>("cancel_triage"),
  /** Файлы .evtx и папки с ними — правилами Sigma. */
  scanEventLogs: (paths: string[]) => invoke<RunResult>("scan_event_logs", { paths }),
  cancelLogScan: () => invoke<void>("cancel_log_scan"),
  scanPaths: (paths: string[], quarantine: boolean) =>
    invoke<ScanResult>("scan_paths", { paths, quarantine }),
  cancelScan: () => invoke<void>("cancel_scan"),
  takeStartupPaths: () => invoke<string[]>("take_startup_paths"),
  takeStartupReport: () => invoke<string | null>("take_startup_report"),
  scheduleStatus: () => invoke<ScheduleStatus>("schedule_status"),
  scheduleApply: (plan: SchedulePlan) => invoke<ScheduleStatus>("schedule_apply", { plan }),
  scheduleRemove: () => invoke<ScheduleStatus>("schedule_remove"),
  settingsGet: () => invoke<Settings>("settings_get"),
  settingsSet: (patch: SettingsPatch) => invoke<Settings>("settings_set", { patch }),
  settingsRevealKey: (service: KeyService) => invoke<string>("settings_reveal_key", { service }),
  settingsCheckKey: (service: KeyService) => invoke<Verdict>("settings_check_key", { service }),
  lookupHashes: (hashes: string[]) => invoke<Reputation[]>("lookup_hashes", { hashes }),
  clamavStatus: (path: string) => invoke<ClamInfo | null>("clamav_status", { path }),
  /** Скачать или обновить базу встроенного ClamAV (freshclam). */
  clamavUpdate: () => invoke<ClamInfo | null>("clamav_update"),
  cancelClamavUpdate: () => invoke<void>("cancel_clamav_update"),
  sigmaStatus: () => invoke<SigmaStatus>("sigma_status"),
  sigmaUpdate: () => invoke<SigmaStatus>("sigma_update"),
  /** Итог последней проверки новой версии smoky, без запроса в сеть. */
  updateStatus: () => invoke<UpdateStatus>("update_status"),
  /** Проверить новую версию: force — по кнопке, иначе раз в сутки, если не отключено. */
  updateCheck: (force: boolean) => invoke<UpdateStatus>("update_check", { force }),
  /** Журналирование Windows, нужное правилам Sigma. */
  auditStatus: () => invoke<AuditStatus>("audit_status"),
  auditApply: () => invoke<AuditStatus>("audit_apply"),
  auditRevert: () => invoke<AuditStatus>("audit_revert"),
  mcpStatus: () => invoke<McpStatus>("mcp_status"),
  mcpConnect: (app: string) => invoke<void>("mcp_connect", { app }),
  mcpDisconnect: (app: string) => invoke<void>("mcp_disconnect", { app }),
  shellStatus: () => invoke<ShellStatus>("shell_status"),
  shellRegister: (lang: string) => invoke<void>("shell_register", { lang }),
  shellUnregister: () => invoke<void>("shell_unregister"),
  quarantineList: () => invoke<QuarantineEntry[]>("quarantine_list"),
  quarantineFile: (path: string, rules: string[], sha256?: string) =>
    invoke<QuarantineEntry>("quarantine_file", { path, rules, sha256 }),
  quarantineRestore: (id: string, to?: string) => invoke<string>("quarantine_restore", { id, to: to ?? null }),
  quarantineDelete: (id: string) => invoke<void>("quarantine_delete", { id }),
  reportsList: () => invoke<ReportEntry[]>("reports_list"),
  reportLoad: (id: string) => invoke<Report>("report_load", { id }),
  reportDelete: (id: string) => invoke<void>("report_delete", { id }),
  reportSaveHtml: (path: string, html: string) => invoke<void>("report_save_html", { path, html }),
  exportForSpecialist: (path: string, days: number, reportId: string | null, html: string | null) =>
    invoke<ExportResult>("export_for_specialist", { path, days, reportId, html }),
  cancelExport: () => invoke<void>("cancel_export"),
};

export type KeyService = "malwarebazaar" | "virustotal";

export type AuditKey = "process_creation" | "process_cmdline" | "scriptblock" | "task_audit";

export interface AuditStatus {
  /** enabled: null — без прав администратора не узнать. */
  items: { key: AuditKey; enabled: boolean | null }[];
  /** smoky включал настройки и может вернуть их как было. */
  can_revert: boolean;
  applied: string | null;
}

/** Ключ в окно не приходит: только задан ли он и его последние 4 символа. */
export interface KeyStatus {
  set: boolean;
  last4: string;
}

export interface Trusted {
  /** `sha256:<хэш>` — файл, `finding:<отпечаток>` — находка триажа,
   *  `item:<категория>|<элемент>` — один элемент групповой находки. */
  key: string;
  label: string;
}

export interface Settings {
  reputation: Record<KeyService, KeyStatus>;
  auto_lookup: boolean;
  clamav: { enabled: boolean; path: string; builtin?: boolean };
  /** Прокси для загрузок: "" — системный прокси Windows. */
  network: { proxy: string };
  trusted: Trusted[];
  /** Проверять новую версию smoky раз в сутки. */
  updates: { auto_check: boolean };
}

/** Изменение настроек: заданные поля заменяют сохранённые. Ключ "" — удалить. */
export interface SettingsPatch {
  malwarebazaar?: string;
  virustotal?: string;
  auto_lookup?: boolean;
  clamav?: Settings["clamav"];
  proxy?: string;
  trusted?: Trusted[];
  update_auto_check?: boolean;
}

/** Новая версия smoky на GitHub. */
export interface UpdateStatus {
  current: string;
  latest: { version: string; url: string; published: string | null } | null;
  /** Последний релиз новее этой сборки. */
  newer: boolean;
  checked: string | null;
  /** Последняя проверка не удалась. */
  error: string | null;
  auto_check: boolean;
}

export interface McpApp {
  id: "claude" | "lmstudio" | "jan";
  found: boolean;
  connected: boolean;
}

export interface McpStatus {
  apps: McpApp[];
  claude_code_command: string;
  /** Блок mcpServers для любой другой программы; compact — краткие ответы. */
  config: string;
  config_compact: string;
}

export interface ClamInfo {
  path: string;
  version: string;
  /** ClamAV из комплекта smoky (clamd + freshclam), а не установленный отдельно. */
  bundled: boolean;
  /** База сигнатур скачана. */
  has_db: boolean;
  /** Не запускается: smoky работает с правами администратора, а этот файл
   *  могут подменить программы без прав. */
  refused: boolean;
}

/** Правила Sigma (пакет Core SigmaHQ) для проверки журналов событий. */
export interface SigmaStatus {
  /** Тег релиза SigmaHQ (`r2026-07-01`); null — правила не скачаны. */
  tag: string | null;
  package: string | null;
  downloaded: string | null;
  files: number;
  dir: string;
  /** Последнее обновление ничего не скачало: версия уже последняя. */
  up_to_date: boolean;
}

export type Verdict =
  | { status: "known"; label: string; detections?: string; first_seen?: string; link: string }
  | { status: "clean"; link: string }
  | { status: "not_found" }
  | { status: "error"; message: string; code?: "bad_key" | "rate_limit" };

export interface Reputation {
  sha256: string;
  malwarebazaar?: Verdict;
  virustotal?: Verdict;
}

/** Находка — обнаруженный сканером файл. */
export function isDetection(f: Finding): boolean {
  return f.category === "File Scan" && !!f.data && typeof (f.data as Detection).path === "string" && !!(f.data as Detection).sha256;
}

/** Сообщение о сбое самой проверки: «доверять» тут нечему. В отчётах
 *  прежних версий сбой ClamAV лежит в категории «File Scan». */
export function isServiceError(f: Finding): boolean {
  return f.category === "ClamAV" || f.category === "Quarantine" || (f.category === "File Scan" && f.message.startsWith("ClamAV failed: "));
}

/** Чего проверка не увидела. */
export interface Gaps {
  cancelled: boolean;
  /** Не проверено ни одного файла. */
  nothing: boolean;
  /** Ошибка ClamAV; null — её нет. */
  clamav: string | null;
  yara: boolean;
  sigma: boolean;
  lists: boolean;
  /** Источники, к которым не было доступа. */
  sources: string[];
}

const NOT_DOWNLOADED: Record<string, "yara" | "sigma" | "lists"> = {
  "Memory Scan": "yara",
  "Event Logs (Sigma)": "sigma",
  "Threat Intel": "lists",
};

/** Что осталось непроверенным. Отчёты прежних версий не хранят этого
 *  отдельно — для них по тексту находок. Так же считает `completeness` в
 *  crates/smoky-app/src/reports.rs. */
export function gapsOf(r: { findings: Finding[] }): Gaps {
  const g: Gaps = { cancelled: false, nothing: false, clamav: null, yara: false, sigma: false, lists: false, sources: [] };
  for (const f of r.findings) {
    const inc = (f.data as { incomplete?: { cancelled: boolean; files_scanned: number; clamav_error: string | null; builtin_only?: boolean } } | null | undefined)
      ?.incomplete;
    if (f.category === "File Scan" && inc) {
      g.cancelled ||= inc.cancelled;
      g.nothing ||= inc.files_scanned === 0;
      g.clamav ??= inc.clamav_error;
      g.yara ||= !!inc.builtin_only;
    } else if (f.message.startsWith("ClamAV failed: ") && isServiceError(f)) {
      g.clamav ??= f.message.slice("ClamAV failed: ".length);
    } else if (f.category === "File Scan" && f.severity === "INFO" && f.message.startsWith("Scanned ")) {
      g.cancelled ||= f.message.includes("cancelled, results are incomplete");
      g.nothing ||= f.message.startsWith("Scanned 0 file");
    } else if (f.category in NOT_DOWNLOADED && f.severity === "INFO" && f.data == null) {
      if (/not (checked|scanned|downloaded)|n't downloaded/.test(f.message)) g[NOT_DOWNLOADED[f.category]] = true;
    } else if (f.category === "Coverage" && Array.isArray(f.data)) {
      for (const s of f.data as { source: string; status: string }[]) {
        // Состояние Defender недоступно и с другим антивирусом, а обновления
        // Windows многие отключают сами — это обычные случаи
        if (s.status === "no_access" || (s.status === "failed" && s.source !== "Microsoft Defender" && s.source !== "Windows Update")) g.sources.push(s.source);
      }
    }
  }
  return g;
}

export function isIncomplete(g: Gaps): boolean {
  return g.cancelled || g.nothing || g.clamav !== null || g.yara || g.sigma || g.lists || g.sources.length > 0;
}

/** Запись карантина для найденного файла: тот же путь и то же содержимое. */
export function inQuarantine(d: { path: string; sha256: string }, list: QuarantineEntry[] | null): boolean {
  const path = d.path.toLowerCase();
  const sha = d.sha256.toLowerCase();
  return !!list?.some((q) => q.original_path.toLowerCase() === path && q.sha256.toLowerCase() === sha);
}

/** Находки, с которыми пользователь ещё не разобрался: без доверенных, без
 *  файлов в карантине и без сбоев ClamAV (о них — «Не проверено»). */
export function openFindings(findings: Finding[], s: Settings | null, quarantine: QuarantineEntry[] | null): Finding[] {
  return splitTrusted(findings, s).shown.filter((f) => !f.message.startsWith("ClamAV failed: ") && (!isDetection(f) || !inQuarantine(f.data as Detection, quarantine)));
}

/** Найденные файлы из отчёта проверки. */
export function detectionsOf(r: { findings: Finding[] } | null | undefined): Detection[] {
  return r ? r.findings.filter(isDetection).map((f) => f.data as Detection) : [];
}

/** Файлы, которые проверка сама поместила в карантин: путь → id записи. */
export function quarantinedOf(r: { findings: Finding[] } | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of r?.findings ?? []) {
    const d = f.data as { path?: string; quarantine_id?: string } | null;
    if (f.category === "Quarantine" && d?.path && d.quarantine_id) out[d.path] = d.quarantine_id;
  }
  return out;
}

/** Пропущенные при проверке файлы (данные итоговой находки). */
export function skippedOf(r: { findings: Finding[] } | null | undefined): { path: string; reason: string }[] {
  for (const f of r?.findings ?? []) {
    if (f.category === "File Scan" && Array.isArray(f.data) && (f.data[0] as { reason?: string })?.reason) return f.data as { path: string; reason: string }[];
  }
  return [];
}

export function hasKeys(s: Settings | null): boolean {
  return !!s && (s.reputation.malwarebazaar.set || s.reputation.virustotal.set);
}

/** Ключ исключения для находки: файл — по SHA-256, прочее — по категории и
 *  тексту без чисел (PID, порты и счётчики меняются от запуска к запуску). */
export function trustKey(f: Finding): string {
  if (isDetection(f)) return `sha256:${(f.data as Detection).sha256.toLowerCase()}`;
  return `finding:${f.category}|${f.message.replace(/\d+/g, "#")}`;
}

export function isTrusted(f: Finding, s: Settings | null): boolean {
  if (!s || s.trusted.length === 0) return false;
  if (groupItems(f)) return splitTrusted([f], s).shown.length === 0;
  const k = trustKey(f);
  return s.trusted.some((t) => t.key === k);
}

/** Элементы групповой находки («Suspicious services detected (2)» и
 *  подобные): data — непустой массив. Иначе null. */
export function groupItems(f: Finding): unknown[] | null {
  if (isDetection(f)) return null;
  return Array.isArray(f.data) && f.data.length > 0 ? f.data : null;
}

/** Поля, которые меняются сами по себе (процесс перезапустился, служба
 *  остановилась, прошло время): в ключ элемента не входят. Любое другое
 *  изменение — путь, командная строка, подписант — даёт новый ключ, и
 *  элемент снова показывается. */
const VOLATILE = new Set([
  "pid",
  "ppid",
  "parent_pid",
  "session",
  "state",
  "status",
  "time",
  "when",
  "start_time",
  "started",
  "uptime_secs",
  "record_id",
  "last_write",
  "count",
]);

function stable(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stable);
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return Object.keys(o)
      .filter((k) => !VOLATILE.has(k))
      .sort()
      .map((k) => [k, stable(o[k])]);
  }
  return v;
}

/** Ключ доверия одного элемента групповой находки. */
export function itemTrustKey(category: string, item: unknown): string {
  return `item:${category}|${JSON.stringify(stable(item))}`;
}

/** Короткая подпись элемента: имя, путь или первая строка. */
export function itemLabel(item: unknown): string {
  if (typeof item === "string") return item;
  if (item && typeof item === "object" && !Array.isArray(item)) {
    const o = item as Record<string, unknown>;
    for (const k of ["name", "display_name", "task_name", "path", "path_name", "exe", "image", "file", "domain", "command"]) {
      const v = o[k];
      if (typeof v === "string" && v.trim()) return v;
    }
    const first = Object.values(o).find((v) => typeof v === "string" && v.trim());
    if (typeof first === "string") return first;
  }
  return JSON.stringify(item);
}

/** Часть групповой находки: те же поля, свои элементы, число в
 *  сообщении — по ним. */
function groupPart(f: Finding, items: unknown[], all: number): Finding {
  return { ...f, data: items, message: f.message.replace(`(${all})`, `(${items.length})`) };
}

/** Разделить находки на показываемые и доверенные. Групповая находка
 *  делится по элементам: доверенные элементы уходят в «доверенное»,
 *  остальные остаются. Доверие ко всей группе (старый ключ `finding:`)
 *  для групп не действует: оно прятало бы и новые элементы. */
export function splitTrusted(findings: Finding[], s: Settings | null): { shown: Finding[]; trusted: Finding[] } {
  const keys = new Set((s?.trusted ?? []).map((t) => t.key));
  const shown: Finding[] = [];
  const trusted: Finding[] = [];
  for (const f of findings) {
    const items = groupItems(f);
    if (!items) {
      (keys.size > 0 && keys.has(trustKey(f)) ? trusted : shown).push(f);
      continue;
    }
    const tr = items.filter((i) => keys.has(itemTrustKey(f.category, i)));
    if (tr.length === 0) shown.push(f);
    else if (tr.length === items.length) trusted.push(f);
    else {
      shown.push(groupPart(f, items.filter((i) => !tr.includes(i)), items.length));
      trusted.push(groupPart(f, tr, items.length));
    }
  }
  return { shown, trusted };
}

/** Самый серьёзный уровень среди находок. */
export function maxSeverity(findings: { severity: Severity }[]): Severity | null {
  let m: Severity | null = null;
  for (const f of findings) {
    if (f.severity === "ALERT") return "ALERT";
    if (f.severity === "WARN") m = "WARN";
    else if (!m) m = "INFO";
  }
  return m;
}

/** Путь из данных находки — чтобы открыть папку. */
export function pathOf(f: Finding): string | null {
  const d = f.data as Record<string, unknown> | null | undefined;
  if (!d || typeof d !== "object" || Array.isArray(d)) return null;
  for (const k of ["path", "exe", "image", "file", "image_path", "binary_path"]) {
    const v = d[k];
    if (typeof v === "string" && /^[a-zA-Z]:\\|^\\\\/.test(v)) return v;
  }
  return null;
}

/** Журнал в выгрузке для специалиста. */
export interface ExportLog {
  channel: string;
  file?: string;
  status: "exported" | "missing" | "denied" | "failed";
  error?: string;
  bytes: number;
}

export interface ExportResult {
  path: string;
  size: number;
  manifest: { computer: string; elevated: boolean; window_days: number; logs: ExportLog[]; file_hashes: number; notes: string[] };
}

/** Расписание проверки: раз в неделю (day: 1 — пн … 7 — вс) или каждый день. */
export interface SchedulePlan {
  daily: boolean;
  day: number;
  time: string;
}

export interface ScheduleLastRun {
  started: string | null;
  finished: string | null;
  report_id: string | null;
  alerts: number;
  new_alerts: string[];
  error: string | null;
}

export interface ScheduleStatus {
  /** Только копия, установленная в Program Files. */
  available: boolean;
  /** Не портативная копия: недоступна, потому что установлена не в Program Files. */
  installed: boolean;
  exe_dir: string;
  enabled: boolean;
  plan: SchedulePlan;
  last: ScheduleLastRun | null;
}

export interface ShellStatus {
  registered: boolean;
  other_exe: boolean;
}

export const on = {
  triageProgress: (f: (p: TriageProgress) => void): Promise<UnlistenFn> =>
    listen<TriageProgress>("triage-progress", (e) => f(e.payload)),
  logsProgress: (f: (p: TriageProgress) => void): Promise<UnlistenFn> =>
    listen<TriageProgress>("logs-progress", (e) => f(e.payload)),
  exportProgress: (f: (p: TriageProgress) => void): Promise<UnlistenFn> =>
    listen<TriageProgress>("export-progress", (e) => f(e.payload)),
  scanProgress: (f: (p: ScanProgress) => void): Promise<UnlistenFn> =>
    listen<ScanProgress>("scan-progress", (e) => f(e.payload)),
  updateLog: (f: (line: string) => void): Promise<UnlistenFn> =>
    listen<string>("update-log", (e) => f(e.payload)),
  /** Строки freshclam при загрузке базы ClamAV. */
  clamavLog: (f: (line: string) => void): Promise<UnlistenFn> =>
    listen<string>("clamav-log", (e) => f(e.payload)),
  /** Ход загрузки правил Sigma. */
  sigmaLog: (f: (line: string) => void): Promise<UnlistenFn> =>
    listen<string>("sigma-log", (e) => f(e.payload)),
  /** Отчёт из уведомления проверки по расписанию (ссылка smoky:report/…). */
  openReport: (f: (id: string) => void): Promise<UnlistenFn> =>
    listen<string>("open-report", (e) => f(e.payload)),
  /** Пути из меню проводника, пришедшие в уже открытое окно. */
  openPaths: (f: (paths: string[]) => void): Promise<UnlistenFn> =>
    listen<string[]>("open-paths", (e) => f(e.payload)),
};

export function counts(findings: { severity: Severity }[]) {
  const c = { ALERT: 0, WARN: 0, INFO: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}

/** Текст ошибки как есть: коды (`@код|параметр`) переводит `te` из i18n. */
export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
