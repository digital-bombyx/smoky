// Общие компоненты: заголовок окна, уровни, список находок.
import { useMemo, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import { ChevronDown, ChevronRight, DatabaseZap, ExternalLink, FolderOpen, Minus, RefreshCw, Square, X } from "lucide-react";
import logo from "./assets/logo.png";
import { counts, type Finding, type Severity } from "./api";
import { useI18n } from "./i18n";
import { useStore } from "./store";

export function TitleBar() {
  const win = getCurrentWindow();
  return (
    <div className="titlebar">
      <div className="drag" data-tauri-drag-region>
        <img src={logo} alt="" data-tauri-drag-region />
        <span data-tauri-drag-region>smoky</span>
      </div>
      <div className="winbtns">
        <button onClick={() => win.minimize()} aria-label="Minimize">
          <Minus size={15} />
        </button>
        <button onClick={() => win.toggleMaximize()} aria-label="Maximize">
          <Square size={12} />
        </button>
        <button className="close" onClick={() => win.close()} aria-label="Close">
          <X size={16} />
        </button>
      </div>
    </div>
  );
}

export function SevPill({ sev }: { sev: Severity }) {
  const { t } = useI18n();
  return <span className={`pill ${sev}`}>{t(`sev.${sev}`)}</span>;
}

export function Counts({ findings }: { findings: Finding[] }) {
  const { t } = useI18n();
  const c = counts(findings);
  return (
    <div className="counts">
      {c.ALERT > 0 && (
        <span className="pill ALERT">
          {c.ALERT} · {t("sev.ALERT")}
        </span>
      )}
      {c.WARN > 0 && (
        <span className="pill WARN">
          {c.WARN} · {t("sev.WARN")}
        </span>
      )}
      <span className="pill INFO">
        {c.INFO} · {t("sev.INFO")}
      </span>
    </div>
  );
}

export function Progress({ value, indeterminate }: { value?: number; indeterminate?: boolean }) {
  return (
    <div className={`progress ${indeterminate ? "indeterminate" : ""}`}>
      <div style={{ width: `${Math.round((value ?? 0) * 100)}%` }} />
    </div>
  );
}

function mitreUrl(id: string) {
  const [tech, sub] = id.split(".");
  return `https://attack.mitre.org/techniques/${tech}/${sub ? sub + "/" : ""}`;
}

function FindingItem({ f, defaultOpen }: { f: Finding; defaultOpen: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  const hasDetails = (f.mitre && f.mitre.length > 0) || f.data != null;
  return (
    <div className={`finding ${f.severity}`}>
      <div className="head" onClick={() => hasDetails && setOpen(!open)}>
        <SevPill sev={f.severity} />
        <div className="msg">
          <div className="cat">{f.category}</div>
          <div className="text">{f.message}</div>
        </div>
        {hasDetails && (open ? <ChevronDown size={16} /> : <ChevronRight size={16} />)}
      </div>
      {open && hasDetails && (
        <div className="body">
          {f.mitre && f.mitre.length > 0 && (
            <div className="mitre">
              {f.mitre.map((m) => (
                <a key={m} title={mitreUrl(m)} onClick={() => openUrl(mitreUrl(m)).catch(() => {})}>
                  {m} <ExternalLink size={11} />
                </a>
              ))}
            </div>
          )}
          {f.data != null && <pre className="data">{JSON.stringify(f.data, null, 2)}</pre>}
        </div>
      )}
    </div>
  );
}

export function FindingList({ findings, reportPath }: { findings: Finding[]; reportPath?: string }) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<Severity | "ALL">("ALL");
  const shown = useMemo(
    () => (filter === "ALL" ? findings : findings.filter((f) => f.severity === filter)),
    [findings, filter],
  );
  const c = counts(findings);
  const opts: (Severity | "ALL")[] = ["ALL", "ALERT", "WARN", "INFO"];
  return (
    <div>
      <div className="row between">
        <div className="filters">
          {opts.map((o) => (
            <button key={o} className={filter === o ? "on" : ""} onClick={() => setFilter(o)}>
              {o === "ALL" ? `${t("findings.filterAll")} ${findings.length}` : `${t(`sev.${o}`)} ${c[o]}`}
            </button>
          ))}
        </div>
        {reportPath && (
          <button className="btn ghost sm" onClick={() => revealItemInDir(reportPath)}>
            <FolderOpen size={14} /> {t("findings.showReport")}
          </button>
        )}
      </div>
      {shown.length === 0 && <div className="muted">{t("findings.empty")}</div>}
      {shown.map((f, i) => (
        <FindingItem key={`${f.time}-${i}`} f={f} defaultOpen={false} />
      ))}
    </div>
  );
}

/** База сигнатур не скачана или устарела: плашка с обновлением в один клик. */
export function DbStaleBanner() {
  const { t } = useI18n();
  const { db, updating, updateLog, updateDb, dbError } = useStore();
  if (!db || (!db.stale && !updating)) return null;
  const text = updating
    ? updateLog[updateLog.length - 1] ?? t("db.updating")
    : db.age_days == null
      ? t("db.staleMissing")
      : t("db.staleOld").replace("{days}", String(db.age_days));
  return (
    <div className={`banner ${dbError && !updating ? "error" : ""}`}>
      <DatabaseZap size={18} />
      <span className="grow">{dbError && !updating ? dbError : text}</span>
      <button className="btn sm" onClick={() => updateDb(db.package ?? "core")} disabled={updating}>
        <RefreshCw size={13} className={updating ? "spin" : ""} />
        {updating ? t("db.updating") : t("db.updateNow")}
      </button>
    </div>
  );
}
