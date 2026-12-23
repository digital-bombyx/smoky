// Состояние приложения: живёт выше страниц, поэтому триаж и проверка
// продолжаются при переходе между вкладками.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import {
  api,
  detectionsOf,
  errorText,
  hasKeys,
  on,
  type AppInfo,
  type DbInfo,
  type ClamInfo,
  type ExportResult,
  type QuarantineEntry,
  type Reputation,
  type ReportEntry,
  type RunResult,
  type ScanProgress,
  type ScanResult,
  type Settings,
  type SettingsPatch,
  type SigmaStatus,
  type TriageProgress,
  type Trusted,
  type UpdateStatus,
} from "./api";

interface TriageState {
  running: boolean;
  cancelling: boolean;
  progress: TriageProgress | null;
  result: RunResult | null;
  error: string | null;
}

interface ScanState {
  targets: string[];
  running: boolean;
  cancelling: boolean;
  /** Когда началась проверка (мс) — для таймера. */
  startedAt: number | null;
  progress: ScanProgress | null;
  /** Сколько файлов собирались проверить (последний прогресс YARA). */
  total: number | null;
  result: ScanResult | null;
  error: string | null;
  quarantine: boolean;
  /** Пути из проводника, пришедшие во время проверки: ждут её конца. */
  queued: string[];
}

/** Долгая операция с прогрессом: живёт здесь, а не на странице, чтобы ход
 *  и ошибка не терялись при переходе между страницами. */
export interface Job<R> {
  running: boolean;
  cancelling: boolean;
  progress: TriageProgress | null;
  result: R | null;
  error: string | null;
}

const IDLE = { running: false, cancelling: false, progress: null, result: null, error: null };

interface SigmaState {
  status: SigmaStatus | null;
  busy: boolean;
  line: string;
  /** Итог последнего обновления: уже последняя версия или скачана новая. */
  done: "fresh" | "updated" | null;
  error: string | null;
}

interface ClamDbState {
  busy: boolean;
  line: string;
  done: boolean;
  error: string | null;
  /** Найденный ClamAV; null — не найден или ещё не искали (`loaded`). */
  info: ClamInfo | null;
  loaded: boolean;
}

interface Store {
  info: AppInfo | null;
  db: DbInfo | null;
  dbError: string | null;
  updating: boolean;
  /** Обновляются только списки abuse.ch. */
  updatingLists: boolean;
  /** Последнее обновление не нашло новой версии правил YARA. */
  dbFresh: boolean;
  updateLog: string[];
  /** Обновить правила YARA и списки abuse.ch; "" — только списки. */
  updateDb: (pkg: string) => Promise<void>;
  sigma: SigmaState;
  updateSigma: () => Promise<void>;
  /** Скачать всё, без чего проверки неполные. */
  downloadMissing: () => void;
  clamDb: ClamDbState;
  updateClamDb: () => Promise<void>;
  /** `null` — ещё загружаются. */
  reports: ReportEntry[] | null;
  refreshReports: () => void;
  /** `null` — ещё загружается. */
  quarantine: QuarantineEntry[] | null;
  quarantineCount: number;
  refreshQuarantine: () => Promise<void>;

  triage: TriageState;
  runTriage: (noBaseline: boolean) => Promise<void>;
  cancelTriage: () => void;

  logs: Job<RunResult>;
  runLogs: (paths: string[]) => Promise<void>;
  cancelLogs: () => void;
  exporting: Job<ExportResult>;
  runExport: (start: () => Promise<ExportResult>) => Promise<void>;
  cancelExport: () => void;

  scan: ScanState;
  /** Проверить пути, дождавшиеся конца проверки. */
  runQueued: () => void;
  setTargets: (t: string[]) => void;
  addTargets: (t: string[]) => void;
  setScanQuarantine: (q: boolean) => void;
  runScan: () => Promise<void>;
  cancelScan: () => void;
  /** Пути из проводника: добавить и запустить проверку. */
  openPaths: (paths: string[]) => void;

  settings: Settings | null;
  saveSettings: (patch: SettingsPatch) => Promise<void>;
  /** Доверять (или перестать) находке или файлу. */
  setTrusted: (item: Trusted | Trusted[], on: boolean) => Promise<void>;
  /** Репутация хэшей найденного: sha256 → ответ сервисов. */
  reputation: Record<string, Reputation>;
  lookupBusy: boolean;
  lookupError: string | null;
  lookup: (hashes: string[]) => Promise<void>;

  /** Новая версия smoky: итог последней проверки. */
  appUpdate: UpdateStatus | null;
  appUpdateBusy: boolean;
  /** Проверить сейчас (кнопка «Проверить обновления»). */
  checkAppUpdate: () => Promise<void>;
  setAppUpdateAuto: (on: boolean) => Promise<void>;
}

/** Как часто окно спрашивает бэкенд, не пора ли проверить (сам он проверяет раз в сутки). */
const UPDATE_POLL_MS = 60 * 60 * 1000;

const Ctx = createContext<Store | null>(null);

export function StoreProvider({ children }: { children: ReactNode }) {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [db, setDb] = useState<DbInfo | null>(null);
  const [dbError, setDbError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);
  const [updateLog, setUpdateLog] = useState<string[]>([]);
  const [reports, setReports] = useState<ReportEntry[] | null>(null);
  const [updatingLists, setUpdatingLists] = useState(false);
  const [dbFresh, setDbFresh] = useState(false);
  const [sigma, setSigma] = useState<SigmaState>({ status: null, busy: false, line: "", done: null, error: null });
  const [clamDb, setClamDb] = useState<ClamDbState>({ busy: false, line: "", done: false, error: null, info: null, loaded: false });
  const [logs, setLogs] = useState<Job<RunResult>>(IDLE);
  const [exporting, setExporting] = useState<Job<ExportResult>>(IDLE);
  const [quarantine, setQuarantine] = useState<QuarantineEntry[] | null>(null);
  const [triage, setTriage] = useState<TriageState>({
    running: false,
    cancelling: false,
    progress: null,
    result: null,
    error: null,
  });
  const [scan, setScan] = useState<ScanState>({
    targets: [],
    running: false,
    cancelling: false,
    startedAt: null,
    progress: null,
    total: null,
    result: null,
    error: null,
    quarantine: false,
    queued: [],
  });
  const [settings, setSettings] = useState<Settings | null>(null);
  const [reputation, setReputation] = useState<Record<string, Reputation>>({});
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [appUpdate, setAppUpdate] = useState<UpdateStatus | null>(null);
  const [appUpdateBusy, setAppUpdateBusy] = useState(false);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const scanRef = useRef(scan);
  scanRef.current = scan;
  const [autoQueue, setAutoQueue] = useState(false);
  const runScanRef = useRef<() => Promise<void>>(async () => {});

  const refreshReports = useCallback(() => {
    api.reportsList().then(setReports).catch(() => {});
  }, []);
  const refreshQuarantine = useCallback(async () => {
    // В списке отчётов файлы из карантина считаются разобранными
    refreshReports();
    await api.quarantineList().then(setQuarantine).catch(() => {});
  }, [refreshReports]);

  useEffect(() => {
    api.appInfo().then(setInfo).catch(() => {});
    api.settingsGet().then(setSettings).catch(() => {});
    api
      .dbInfo()
      .then(setDb)
      .catch((e) => setDbError(errorText(e)));
    api
      .sigmaStatus()
      .then((status) => setSigma((s) => ({ ...s, status })))
      .catch((e) => setSigma((s) => ({ ...s, error: errorText(e) })));
    refreshQuarantine();

    // Новая версия: сначала сохранённый итог, затем проверка, если подошёл
    // срок (раз в сутки, если не отключено); окно может быть открыто днями
    api.updateStatus().then(setAppUpdate).catch(() => {});
    const autoCheck = () =>
      api
        .updateCheck(false)
        .then(setAppUpdate)
        .catch(() => {});
    autoCheck();
    const poll = window.setInterval(autoCheck, UPDATE_POLL_MS);

    const unl = [
      on.triageProgress((p) => setTriage((s) => ({ ...s, progress: p }))),
      on.scanProgress((p) =>
        setScan((s) => ({ ...s, progress: p, total: p.engine === "YARA" ? p.total : s.total ?? p.total })),
      ),
      on.updateLog((line) => setUpdateLog((l) => [...l, line])),
      on.sigmaLog((line) => setSigma((s) => ({ ...s, line }))),
      on.clamavLog((line) => setClamDb((s) => ({ ...s, line }))),
      on.logsProgress((progress) => setLogs((s) => ({ ...s, progress }))),
      on.exportProgress((progress) => setExporting((s) => ({ ...s, progress }))),
    ];
    return () => {
      window.clearInterval(poll);
      unl.forEach((p) => p.then((f) => f()));
    };
  }, [refreshReports, refreshQuarantine]);

  // Выключенный ClamAV не ищем: поиск запускает его программу за версией
  const clamPath = settings?.clamav.enabled ? settings.clamav.path : null;
  useEffect(() => {
    if (clamPath === null) return;
    let current = true;
    const found = (info: ClamInfo | null) => current && setClamDb((s) => ({ ...s, info, loaded: true }));
    api.clamavStatus(clamPath).then(found).catch(() => found(null));
    return () => {
      current = false;
    };
  }, [clamPath]);

  const updateDb = async (pkg: string) => {
    if (updating || updatingLists) return;
    if (pkg) {
      setUpdating(true);
      setDbError(null);
      setDbFresh(false);
    }
    setUpdatingLists(true);
    setUpdateLog([]);
    try {
      const next = await api.updateRules(pkg);
      setDbFresh(!!pkg && !!db?.downloaded && db.downloaded === next.downloaded && db.package === next.package);
      setDb(next);
    } catch (e) {
      setDbError(errorText(e));
      // Списки abuse.ch могли обновиться и без правил
      api.dbInfo().then(setDb).catch(() => {});
    } finally {
      setUpdating(false);
      setUpdatingLists(false);
    }
  };

  const updateSigma = async () => {
    if (sigma.busy) return;
    setSigma((s) => ({ ...s, busy: true, line: "", done: null, error: null }));
    try {
      const status = await api.sigmaUpdate();
      setSigma({ status, busy: false, line: "", done: status.up_to_date ? "fresh" : "updated", error: null });
    } catch (e) {
      setSigma((s) => ({ ...s, busy: false, error: errorText(e) }));
    }
  };

  const downloadMissing = () => {
    if (db?.builtin_only) updateDb(db.package ?? "core");
    else if (db && !db.ioc.updated) updateDb("");
    if (sigma.status && !sigma.status.tag) updateSigma();
  };

  const updateClamDb = async () => {
    if (clamDb.busy) return;
    setClamDb((s) => ({ ...s, busy: true, line: "", done: false, error: null }));
    try {
      const info = await api.clamavUpdate();
      setClamDb((s) => ({ busy: false, line: "", done: true, error: null, info: info ?? s.info, loaded: true }));
    } catch (e) {
      const m = errorText(e);
      setClamDb((s) => ({ ...s, busy: false, line: "", error: m === "cancelled" ? null : m }));
    }
  };

  const runLogs = async (paths: string[]) => {
    if (logs.running) return;
    setLogs({ ...IDLE, running: true });
    try {
      const result = await api.scanEventLogs(paths);
      setLogs({ ...IDLE, result });
    } catch (e) {
      const m = errorText(e);
      setLogs({ ...IDLE, error: m === "@triage_cancelled" ? null : m });
    }
    refreshReports();
  };

  const runExport = async (start: () => Promise<ExportResult>) => {
    if (exporting.running) return;
    setExporting({ ...IDLE, running: true });
    try {
      const result = await start();
      setExporting({ ...IDLE, result });
    } catch (e) {
      const m = errorText(e);
      setExporting({ ...IDLE, error: m === "@export_cancelled" ? null : m });
    }
  };

  const triageRef = useRef(triage);
  triageRef.current = triage;
  const runTriage = async (noBaseline: boolean) => {
    if (triageRef.current.running) return;
    setTriage({ running: true, cancelling: false, progress: null, result: null, error: null });
    try {
      const result = await api.runTriage(noBaseline);
      setTriage({ running: false, cancelling: false, progress: null, result, error: null });
    } catch (e) {
      const err = errorText(e);
      // Отмену пользователь сделал сам — это не ошибка
      setTriage({
        running: false,
        cancelling: false,
        progress: null,
        result: null,
        error: err === "@triage_cancelled" ? null : err,
      });
    }
    refreshReports();
  };
  const cancelTriage = () => {
    setTriage((s) => ({ ...s, cancelling: true }));
    api.cancelTriage().catch(() => {});
  };

  const lookup = useCallback(async (hashes: string[]) => {
    if (!hashes.length) return;
    setLookupBusy(true);
    setLookupError(null);
    try {
      const res = await api.lookupHashes(hashes);
      setReputation((r) => ({ ...r, ...Object.fromEntries(res.map((x) => [x.sha256, x])) }));
    } catch (e) {
      setLookupError(errorText(e));
    } finally {
      setLookupBusy(false);
    }
  }, []);

  const saveSettings = async (patch: SettingsPatch) => {
    setSettings(await api.settingsSet(patch));
  };

  const checkAppUpdate = async () => {
    setAppUpdateBusy(true);
    try {
      setAppUpdate(await api.updateCheck(true));
    } finally {
      setAppUpdateBusy(false);
    }
  };
  const setAppUpdateAuto = async (on: boolean) => {
    await saveSettings({ update_auto_check: on });
    // Включили — проверить сразу, если сутки уже прошли
    setAppUpdate(await (on ? api.updateCheck(false) : api.updateStatus()));
  };
  const setTrusted = async (item: Trusted | Trusted[], on: boolean) => {
    const items = Array.isArray(item) ? item : [item];
    const keys = new Set(items.map((i) => i.key));
    const cur = settingsRef.current?.trusted ?? [];
    const rest = cur.filter((t) => !keys.has(t.key));
    await saveSettings({ trusted: on ? [...rest, ...items] : rest });
    refreshReports();
  };

  const startScan = async (targets: string[]) => {
    const { quarantine } = scanRef.current;
    let clean = false;
    setScan((s) => ({
      ...s,
      targets,
      queued: s.queued.filter((p) => !targets.includes(p)),
      running: true,
      cancelling: false,
      startedAt: Date.now(),
      progress: null,
      total: null,
      result: null,
      error: null,
    }));
    try {
      const result = await api.scanPaths(targets, quarantine);
      setScan((s) => ({ ...s, running: false, cancelling: false, result }));
      // Файлы, дождавшиеся очереди, — сразу, если смотреть в итоге нечего
      clean = !result.cancelled && detectionsOf(result.report).length === 0;
      // Хэши найденного — в MalwareBazaar/VirusTotal, если пользователь так настроил
      const st = settingsRef.current;
      if (st?.auto_lookup && hasKeys(st)) {
        const hashes = detectionsOf(result.report).map((d) => d.sha256);
        lookup(hashes);
      }
    } catch (e) {
      setScan((s) => ({ ...s, running: false, cancelling: false, error: errorText(e) }));
    }
    refreshQuarantine();
    if (clean) setAutoQueue(true);
  };
  const runScan = () => startScan(scanRef.current.targets);
  runScanRef.current = runScan;
  const runQueued = () => {
    const { running, queued } = scanRef.current;
    if (!running && queued.length) startScan(queued);
  };
  useEffect(() => {
    if (!autoQueue || scan.running) return;
    setAutoQueue(false);
    runQueued();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoQueue, scan.running]);

  // Выделение нескольких файлов в проводнике приходит по одному пути на
  // запуск: собираем пути, пока они идут, и проверяем всё разом
  const openTimer = useRef<number | null>(null);
  const openPaths = useCallback((paths: string[]) => {
    const s = scanRef.current;
    if (s.running) {
      setScan((st) => ({ ...st, queued: Array.from(new Set([...st.queued, ...paths])) }));
      return;
    }
    const fresh = openTimer.current === null;
    setScan((st) => ({
      ...st,
      targets: Array.from(new Set([...(fresh ? [] : st.targets), ...paths])),
      ...(fresh ? { result: null, error: null } : {}),
    }));
    if (openTimer.current !== null) window.clearTimeout(openTimer.current);
    openTimer.current = window.setTimeout(() => {
      openTimer.current = null;
      if (!scanRef.current.running) runScanRef.current();
    }, 700);
  }, []);

  const addTargets = useCallback(
    (t: string[]) => setScan((s) => (s.running ? s : { ...s, targets: Array.from(new Set([...s.targets, ...t])) })),
    [],
  );

  return (
    <Ctx.Provider
      value={{
        info,
        db,
        dbError,
        updating,
        updatingLists,
        dbFresh,
        updateLog,
        updateDb,
        sigma,
        updateSigma,
        downloadMissing,
        clamDb,
        updateClamDb,
        reports,
        refreshReports,
        quarantine,
        quarantineCount: quarantine?.length ?? 0,
        refreshQuarantine,
        triage,
        runTriage,
        cancelTriage,
        logs,
        runLogs,
        cancelLogs: () => {
          setLogs((s) => ({ ...s, cancelling: true }));
          api.cancelLogScan().catch(() => {});
        },
        exporting,
        runExport,
        cancelExport: () => {
          setExporting((s) => ({ ...s, cancelling: true }));
          api.cancelExport().catch(() => {});
        },
        scan,
        runQueued,
        setTargets: (t) => setScan((s) => ({ ...s, targets: t })),
        addTargets,
        setScanQuarantine: (q) => setScan((s) => ({ ...s, quarantine: q })),
        runScan,
        cancelScan: () => {
          setScan((s) => ({ ...s, cancelling: true }));
          api.cancelScan().catch(() => {});
        },
        openPaths,
        settings,
        saveSettings,
        setTrusted,
        reputation,
        lookupBusy,
        lookupError,
        lookup,
        appUpdate,
        appUpdateBusy,
        checkAppUpdate,
        setAppUpdateAuto,
      }}
    >
      {children}
    </Ctx.Provider>
  );
}

export function useStore(): Store {
  const c = useContext(Ctx);
  if (!c) throw new Error("StoreProvider missing");
  return c;
}
