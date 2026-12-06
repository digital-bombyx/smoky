import { useState } from "react";
import { Loader2, Play, ShieldCheck, ShieldX, Square, TriangleAlert } from "lucide-react";
import { counts, isTrusted } from "../api";
import { ErrorLine, FindingList, Progress, problemsText } from "../components";
import { formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

export function Triage() {
  const { t, lang, tStep } = useI18n();
  const { info, triage, runTriage, cancelTriage, settings } = useStore();
  const [noBaseline, setNoBaseline] = useState(false);
  const p = triage.progress;
  const result = triage.result;
  // Доверенные находки в итог не входят
  const c = result ? counts(result.report.findings.filter((f) => !isTrusted(f, settings))) : null;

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
              <div className={`icon ${c.ALERT ? "bad" : c.WARN ? "warn" : "clean"}`} aria-hidden>
                {c.ALERT ? <ShieldX size={24} /> : c.WARN ? <TriangleAlert size={24} /> : <ShieldCheck size={24} />}
              </div>
              <div>
                <h2>
                  {c.ALERT || c.WARN ? t("triage.verdictBad", { parts: problemsText(c, lang) }) : t("triage.verdictClean")}
                </h2>
                <div className="small" style={{ marginTop: 4 }}>
                  {c.ALERT ? t("triage.todoAlert") : c.WARN ? t("triage.todoWarn") : t("triage.todoClean")}
                </div>
                <div className="muted small" style={{ marginTop: 4 }}>
                  {formatDate(result.report.started, lang)} · {result.report.system.computer_name}
                </div>
              </div>
            </div>
            <FindingList findings={result.report.findings} reportPath={result.report_path} />
          </>
        )}
      </div>
    </>
  );
}
