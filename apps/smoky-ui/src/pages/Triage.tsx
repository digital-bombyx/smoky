import { useState } from "react";
import { Loader2, Play, ShieldCheck, ShieldX, TriangleAlert } from "lucide-react";
import { counts } from "../api";
import { FindingList, Progress } from "../components";
import { formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

export function Triage() {
  const { t, lang } = useI18n();
  const { info, triage, runTriage } = useStore();
  const [noBaseline, setNoBaseline] = useState(false);
  const p = triage.progress;
  const result = triage.result;
  const c = result ? counts(result.report.findings) : null;

  return (
    <>
      <div className="page-head">
        <h1>{t("triage.title")}</h1>
        <p>{t("triage.subtitle")}</p>
      </div>
      <div className="stack">
        <div className="card stack">
          <div className="row between">
            <button className="btn primary" onClick={() => runTriage(noBaseline)} disabled={triage.running}>
              {triage.running ? <Loader2 size={15} className="spin" /> : <Play size={15} />}
              {triage.running ? t("triage.running") : t("triage.run")}
            </button>
            <label className="check">
              <input
                type="checkbox"
                checked={noBaseline}
                onChange={(e) => setNoBaseline(e.target.checked)}
                disabled={triage.running}
              />
              {t("triage.noBaseline")}
            </label>
          </div>
          {info && !info.is_admin && <div className="muted small">{t("triage.uac")}</div>}
          {triage.running && (
            <div className="stack" style={{ gap: 8 }}>
              <Progress value={p ? p.step / p.total : 0} indeterminate={!p} />
              <div className="muted small">{p ? `[${p.step}/${p.total}] ${p.what}…` : "…"}</div>
            </div>
          )}
          {triage.error && <div style={{ color: "var(--alert)" }}>{triage.error}</div>}
        </div>

        {result && c && (
          <>
            <div className="card big-result">
              <div className={`icon ${c.ALERT ? "bad" : c.WARN ? "warn" : "clean"}`}>
                {c.ALERT ? <ShieldX size={24} /> : c.WARN ? <TriangleAlert size={24} /> : <ShieldCheck size={24} />}
              </div>
              <div>
                <h2>{t("triage.done")}</h2>
                <div className="muted small">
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
