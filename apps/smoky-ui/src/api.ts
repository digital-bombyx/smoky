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

export interface Report {
  smoky_version: string;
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
  stale: boolean;
}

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
  kind: "triage" | "file_scan";
  path: string;
  started: string;
  alerts: number;
  warns: number;
  infos: number;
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
  }[];
  signature?: { status: string; signer: string; trusted: boolean };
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
  updateRules: (pkg: string) => invoke<DbInfo>("update_rules", { package: pkg }),
  runTriage: (noBaseline = false) => invoke<RunResult>("run_triage", { noBaseline }),
  scanPaths: (paths: string[], quarantine: boolean) =>
    invoke<ScanResult>("scan_paths", { paths, quarantine }),
  cancelScan: () => invoke<void>("cancel_scan"),
  takeStartupPaths: () => invoke<string[]>("take_startup_paths"),
  settingsGet: () => invoke<Settings>("settings_get"),
  settingsSet: (settings: Settings) => invoke<void>("settings_set", { settings }),
  lookupHashes: (hashes: string[]) => invoke<Reputation[]>("lookup_hashes", { hashes }),
  clamavStatus: (path: string) => invoke<ClamInfo | null>("clamav_status", { path }),
  mcpStatus: () => invoke<McpStatus>("mcp_status"),
  mcpConnect: () => invoke<void>("mcp_connect"),
  mcpDisconnect: () => invoke<void>("mcp_disconnect"),
  shellStatus: () => invoke<ShellStatus>("shell_status"),
  shellRegister: (lang: string) => invoke<void>("shell_register", { lang }),
  shellUnregister: () => invoke<void>("shell_unregister"),
  quarantineList: () => invoke<QuarantineEntry[]>("quarantine_list"),
  quarantineFile: (path: string, rules: string[], sha256?: string) =>
    invoke<QuarantineEntry>("quarantine_file", { path, rules, sha256 }),
  quarantineRestore: (id: string) => invoke<string>("quarantine_restore", { id }),
  quarantineDelete: (id: string) => invoke<void>("quarantine_delete", { id }),
  reportsList: () => invoke<ReportEntry[]>("reports_list"),
  reportLoad: (id: string) => invoke<Report>("report_load", { id }),
};

export interface Settings {
  reputation: { malwarebazaar: string; virustotal: string };
  auto_lookup: boolean;
  clamav: { enabled: boolean; path: string };
}

export interface McpStatus {
  claude_desktop: boolean;
  connected: boolean;
  claude_code_command: string;
}

export interface ClamInfo {
  path: string;
  version: string;
}

export type Verdict =
  | { status: "known"; label: string; detections?: string; first_seen?: string; link: string }
  | { status: "clean"; link: string }
  | { status: "not_found" }
  | { status: "error"; message: string };

export interface Reputation {
  sha256: string;
  malwarebazaar?: Verdict;
  virustotal?: Verdict;
}

/** Найденные файлы из отчёта проверки. */
export function detectionsOf(r: RunResult | null): Detection[] {
  return r
    ? r.report.findings
        .filter((f) => f.category === "File Scan" && f.data && (f.data as Detection).path)
        .map((f) => f.data as Detection)
    : [];
}

export function hasKeys(s: Settings | null): boolean {
  return !!s && (s.reputation.malwarebazaar.trim() !== "" || s.reputation.virustotal.trim() !== "");
}

export interface ShellStatus {
  registered: boolean;
  other_exe: boolean;
}

export const on = {
  triageProgress: (f: (p: TriageProgress) => void): Promise<UnlistenFn> =>
    listen<TriageProgress>("triage-progress", (e) => f(e.payload)),
  scanProgress: (f: (p: ScanProgress) => void): Promise<UnlistenFn> =>
    listen<ScanProgress>("scan-progress", (e) => f(e.payload)),
  updateLog: (f: (line: string) => void): Promise<UnlistenFn> =>
    listen<string>("update-log", (e) => f(e.payload)),
  /** Пути из меню проводника, пришедшие в уже открытое окно. */
  openPaths: (f: (paths: string[]) => void): Promise<UnlistenFn> =>
    listen<string[]>("open-paths", (e) => f(e.payload)),
};

export function counts(findings: Finding[]) {
  const c = { ALERT: 0, WARN: 0, INFO: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
