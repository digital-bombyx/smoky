import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  ChevronDown,
  FileText,
  FolderOpen,
  Loader2,
  Package,
  Play,
  ScrollText,
  ShieldCheck,
  ShieldX,
  Square,
  TriangleAlert,
} from "lucide-react";
import {
  api,
  counts,
  gapsOf,
  isIncomplete,
  splitTrusted,
  type ExportLog,
} from "../api";
import { ErrorLine, FindingList, GapsNote, Progress, problemsText } from "../components";
import { formatBytes, formatDate, useI18n } from "../i18n";
import { reportHtml } from "../reportHtml";
import { useStore } from "../store";

export function Triage() {
  const { t, lang, tStep } = useI18n();
  const { info, triage, runTriage, cancelTriage, settings } = useStore();
  const [noBaseline, setNoBaseline] = useState(false);
  const p = triage.progress;
  const result = triage.result;
  // Доверенные находки в итог не входят
  const c = result ? counts(splitTrusted(result.report.findings, settings).shown) : null;
  const gaps = result ? gapsOf(result.report) : null;
  const partly = !!gaps && isIncomplete(gaps);

  return (
    <>
      <div className="page-head">
        <h1>{t("triage.title")}</h1>
        <p>{t("triage.subtitle")}</p>
      </div>
      <div className="stack">
        <div className="card stack">
          <div className="row between">
            <div className="row">
              <button className="btn primary" onClick={() => runTriage(noBaseline)} disabled={triage.running}>
                {triage.running ? <Loader2 size={15} className="spin" /> : <Play size={15} />}
                {triage.running ? t("triage.running") : t("triage.run")}
              </button>
              {triage.running && (
                <button className="btn" onClick={cancelTriage} disabled={triage.cancelling}>
                  {triage.cancelling ? <Loader2 size={13} className="spin" /> : <Square size={13} />}
                  {triage.cancelling ? t("triage.cancelling") : t("triage.cancel")}
                </button>
              )}
            </div>
            <label className="check" title={t("triage.noBaselineHint")}>
              <input
                type="checkbox"
                checked={noBaseline}
                onChange={(e) => setNoBaseline(e.target.checked)}
                disabled={triage.running}
                aria-describedby="nobase-hint"
              />
              {t("triage.noBaseline")}
            </label>
          </div>
          {noBaseline && (
            <div id="nobase-hint" className="muted small">
              {t("triage.noBaselineHint")}
            </div>
          )}
          {info && !info.is_admin && <div className="muted small">{t("triage.uac")}</div>}
          {triage.running && (
            <div className="stack" style={{ gap: 8 }}>
              <Progress value={p ? p.step / p.total : 0} indeterminate={!p} label={t("triage.running")} />
              <div className="muted small" aria-live="polite">
                {p ? t("triage.step", { step: p.step, total: p.total, what: tStep(p.what) }) : "…"}
              </div>
            </div>
          )}
          <ErrorLine text={triage.error} />
        </div>

        {result && c && (
          <>
            <div className="card big-result" role="status">
              <div className={`icon ${c.ALERT ? "bad" : c.WARN || partly ? "warn" : "clean"}`} aria-hidden>
                {c.ALERT ? <ShieldX size={24} /> : c.WARN || partly ? <TriangleAlert size={24} /> : <ShieldCheck size={24} />}
              </div>
              <div>
                <h2>
                  {c.ALERT || c.WARN
                    ? t("triage.verdictBad", { parts: problemsText(c, lang) })
                    : t(partly ? "triage.verdictPartly" : "triage.verdictClean")}
                </h2>
                {(c.ALERT > 0 || c.WARN > 0 || !partly) && (
                  <div className="small" style={{ marginTop: 4 }}>
                    {c.ALERT ? t("triage.todoAlert") : c.WARN ? t("triage.todoWarn") : t("triage.todoClean")}
                  </div>
                )}
                {gaps && <GapsNote gaps={gaps} />}
                <div className="muted small" style={{ marginTop: 4 }}>
                  {formatDate(result.report.started, lang)} · {result.report.system.computer_name}
                </div>
              </div>
            </div>
            <FindingList findings={result.report.findings} reportPath={result.report_path} />
          </>
        )}

        <ExportCard />
        <EvtxCard />
      </div>
    </>
  );
}

/** Файлы журналов .evtx (с другого компьютера или архивные) — правилами Sigma. */
function EvtxCard() {
  const { t, lang } = useI18n();
  const { settings, logs, runLogs, cancelLogs } = useStore();
  const { running, cancelling, progress, result, error: err } = logs;
  // Вернулись на страницу, пока идёт работа или есть ошибка, — раздел открыт
  const [wasActive] = useState(running || !!err);

  const pick = async (directory: boolean) => {
    const sel = await open(
      directory ? { directory: true, multiple: true } : { multiple: true, filters: [{ name: "Event logs", extensions: ["evtx"] }] },
    ).catch(() => null);
    if (!sel) return;
    const paths = Array.isArray(sel) ? sel : [sel];
    if (paths.length) runLogs(paths);
  };

  const c = result ? counts(splitTrusted(result.report.findings, settings).shown) : null;
  return (
    <>
      <details className="card disclosure" open={wasActive}>
        <summary>
          <ScrollText size={16} aria-hidden /> {t("logs.title")}
          <ChevronDown size={16} aria-hidden />
        </summary>
        <div className="stack">
          <div className="muted small">{t("logs.text")}</div>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <button className="btn" onClick={() => pick(false)} disabled={running}>
              {running ? <Loader2 size={14} className="spin" /> : <FileText size={14} />}
              {running ? t("logs.running") : t("logs.files")}
            </button>
            <button className="btn" onClick={() => pick(true)} disabled={running}>
              <FolderOpen size={14} /> {t("logs.folder")}
            </button>
            {running && (
              <button
                className="btn"
                onClick={cancelLogs}
                disabled={cancelling}
              >
                {cancelling ? <Loader2 size={13} className="spin" /> : <Square size={13} />}
                {cancelling ? t("triage.cancelling") : t("triage.cancel")}
              </button>
            )}
          </div>
          {running && (
            <div className="stack" style={{ gap: 8 }}>
              <Progress value={progress ? progress.step / progress.total : 0} indeterminate={!progress} label={t("logs.running")} />
              <div className="muted small mono path" aria-live="polite">
                {progress ? t("logs.step", { step: progress.step, total: progress.total, what: progress.what }) : "…"}
              </div>
            </div>
          )}
          <div className="muted small">{t("logs.howto")}</div>
          <ErrorLine text={err} />
        </div>
      </details>
      {result && c && (
        <>
          <div className="card big-result" role="status">
            <div className={`icon ${c.ALERT ? "bad" : c.WARN ? "warn" : "clean"}`} aria-hidden>
              {c.ALERT ? <ShieldX size={24} /> : c.WARN ? <TriangleAlert size={24} /> : <ShieldCheck size={24} />}
            </div>
            <div>
              <h2>{c.ALERT || c.WARN ? t("triage.verdictBad", { parts: problemsText(c, lang) }) : t("triage.verdictClean")}</h2>
              <div className="muted small" style={{ marginTop: 4 }}>
                {formatDate(result.report.started, lang)} · {t("logs.done")}
              </div>
            </div>
          </div>
          <FindingList findings={result.report.findings} reportPath={result.report_path} />
        </>
      )}
    </>
  );
}

const EXPORT_DAYS = [1, 7, 30, 0] as const;

/** Выгрузка для специалиста: zip с отчётом, журналами и хэшами файлов. */
function ExportCard() {
  const i18n = useI18n();
  const { t, lang } = i18n;
  const { info, reports, refreshReports, settings, triage, exporting, runExport, cancelExport } = useStore();
  const [days, setDays] = useState<number>(7);
  const { running, cancelling, progress, result, error: err } = exporting;
  const [wasActive] = useState(running || !!err || !!result);
  // Список отчётов обновляется и после новой проверки системы
  useEffect(refreshReports, [refreshReports, triage.result]);

  const latest = reports?.find((r) => r.kind === "triage") ?? null;

  const run = async () => {
    const date = new Date().toISOString().slice(0, 10);
    const computer = (info?.computer_name || "pc").replace(/[^A-Za-z0-9_-]/g, "_");
    const to = await save({
      defaultPath: `smoky-export-${computer}-${date}.zip`,
      filters: [{ name: "ZIP", extensions: ["zip"] }],
    }).catch(() => null);
    if (!to) return;
    runExport(async () => {
      // HTML собирает окно — тем же кодом, что «Сохранить в HTML» в «Отчётах»
      let html: string | null = null;
      if (latest) {
        const report = await api.reportLoad(latest.id);
        html = reportHtml(report, "triage", i18n, settings);
      }
      return api.exportForSpecialist(to, days, latest?.id ?? null, html);
    });
  };

  const stepName = (w: string) =>
    w === "Report"
      ? t("export.stepReport")
      : w === "File hashes"
        ? t("export.stepHashes")
        : w === "Archive"
          ? t("export.stepArchive")
          : w;
  const channels = (s: ExportLog["status"]) =>
    (result?.manifest.logs ?? [])
      .filter((l) => l.status === s)
      .map((l) => l.channel)
      .join(", ");
  const failed = (result?.manifest.logs ?? [])
    .filter((l) => l.status === "failed")
    .map((l) => `${l.channel}${l.error ? ` (${l.error})` : ""}`)
    .join(", ");

  return (
    <details className="card disclosure" open={wasActive}>
      <summary>
        <Package size={16} aria-hidden /> {t("export.title")}
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="stack">
        <div className="muted small">{t("export.text")}</div>
        <div className="small">
          <TriangleAlert size={13} aria-hidden style={{ verticalAlign: "-2px" }} /> {t("export.privacy")}
        </div>
        <div className="muted small">
          {latest ? t("export.reportFrom", { date: formatDate(latest.started, lang) }) : t("export.noReport")}
        </div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <label className="row small" style={{ gap: 6 }}>
            {t("export.days")}
            <select value={days} onChange={(e) => setDays(Number(e.target.value))} disabled={running}>
              {EXPORT_DAYS.map((d) => (
                <option key={d} value={d}>
                  {t(d === 1 ? "export.days1" : d === 7 ? "export.days7" : d === 30 ? "export.days30" : "export.daysAll")}
                </option>
              ))}
            </select>
          </label>
          <button className="btn" onClick={run} disabled={running || triage.running}>
            {running ? <Loader2 size={14} className="spin" /> : <Package size={14} />}
            {running ? t("export.running") : t("export.run")}
          </button>
          {running && (
            <button
              className="btn"
              onClick={cancelExport}
              disabled={cancelling}
            >
              {cancelling ? <Loader2 size={13} className="spin" /> : <Square size={13} />}
              {cancelling ? t("triage.cancelling") : t("triage.cancel")}
            </button>
          )}
        </div>
        {info && !info.is_admin && <div className="muted small">{t("export.uac")}</div>}
        {running && (
          <div className="stack" style={{ gap: 8 }}>
            <Progress value={progress ? progress.step / progress.total : 0} indeterminate={!progress} label={t("export.running")} />
            <div className="muted small" aria-live="polite">
              {progress ? t("export.step", { step: progress.step, total: progress.total, what: stepName(progress.what) }) : "…"}
            </div>
          </div>
        )}
        {result && (
          <div className="stack" style={{ gap: 4 }} role="status">
            <div className="small">
              {t("export.done", { path: result.path, size: formatBytes(result.size, lang) })}{" "}
              <button className="btn sm" onClick={() => revealItemInDir(result.path).catch(() => {})}>
                <FolderOpen size={13} /> {t("export.show")}
              </button>
            </div>
            {channels("denied") && <div className="muted small">{t("export.denied", { 0: channels("denied") })}</div>}
            {channels("missing") && <div className="muted small">{t("export.missing", { 0: channels("missing") })}</div>}
            {failed && <div className="error-text small">{t("export.failed", { 0: failed })}</div>}
          </div>
        )}
        <ErrorLine text={err} />
      </div>
    </details>
  );
}
