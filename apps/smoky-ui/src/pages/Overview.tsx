import { useState } from "react";
import { Activity, Database, FileSearch, Loader2, RefreshCw, ShieldAlert } from "lucide-react";
import { Counts, DbStaleBanner } from "../components";
import { filesWord, formatDate, useI18n } from "../i18n";
import { useStore } from "../store";
import type { Page } from "../App";

export function DbCard() {
  const { t, lang } = useI18n();
  const { db, dbError, updating, updateLog, updateDb } = useStore();
  const [pkg, setPkg] = useState("core");
  return (
    <div className="card stack">
      <div className="row between">
        <h3 className="row">
          <Database size={16} /> {t("overview.db")}
        </h3>
        {db && !db.builtin_only && (
          <span className="pill tag">
            {db.package} · {db.version}
          </span>
        )}
      </div>
      {!db && !dbError && (
        <div className="muted row">
          <Loader2 size={14} className="spin" /> {t("db.loading")}
        </div>
      )}
      {db && (
        <div>
          {db.builtin_only ? (
            <span style={{ color: "var(--warn)" }}>{t("db.builtin")}</span>
          ) : (
            <>
              <div style={{ fontSize: 22, fontWeight: 650 }}>
                {db.rule_count.toLocaleString()} <span className="muted small">{t("db.rules")}</span>
              </div>
              <div className="small" style={{ color: db.stale ? "var(--warn)" : "var(--muted)" }}>
                {formatDate(db.downloaded, lang)}
              </div>
            </>
          )}
        </div>
      )}
      {dbError && <div style={{ color: "var(--alert)" }}>{dbError}</div>}
      <div className="row">
        <select value={pkg} onChange={(e) => setPkg(e.target.value)} disabled={updating}>
          <option value="core">{t("db.core")}</option>
          <option value="extended">{t("db.extended")}</option>
          <option value="full">{t("db.full")}</option>
        </select>
        <button className="btn" onClick={() => updateDb(pkg)} disabled={updating}>
          <RefreshCw size={14} className={updating ? "spin" : ""} />
          {updating ? t("db.updating") : t("db.update")}
        </button>
      </div>
      {updating && updateLog.length > 0 && <div className="log">{updateLog[updateLog.length - 1]}</div>}
    </div>
  );
}

export function Overview({ go }: { go: (p: Page) => void }) {
  const { t, lang } = useI18n();
  const { reports, quarantineCount, triage, scan } = useStore();
  const lastTriage = reports.find((r) => r.kind === "triage");
  const lastScan = reports.find((r) => r.kind === "file_scan");

  return (
    <>
      <div className="page-head">
        <h1>{t("overview.title")}</h1>
        <p>{t("overview.subtitle")}</p>
      </div>
      <DbStaleBanner />
      <div className="stack">
        <div className="grid2">
          <div className="card action-card">
            <div className="icon">
              <Activity size={22} />
            </div>
            <div>
              <h3>{t("overview.triage.title")}</h3>
              <div className="muted">{t("overview.triage.text")}</div>
            </div>
            <div className="row">
              <button className="btn primary" onClick={() => go("triage")}>
                {triage.running ? <Loader2 size={15} className="spin" /> : null}
                {triage.running ? t("triage.running") : t("overview.run")}
              </button>
            </div>
          </div>
          <div className="card action-card">
            <div className="icon">
              <FileSearch size={22} />
            </div>
            <div>
              <h3>{t("overview.scan.title")}</h3>
              <div className="muted">{t("overview.scan.text")}</div>
            </div>
            <div className="row">
              <button className="btn primary" onClick={() => go("scan")}>
                {scan.running ? <Loader2 size={15} className="spin" /> : null}
                {scan.running ? t("triage.running") : t("overview.open")}
              </button>
            </div>
          </div>
        </div>

        <div className="grid3">
          <div className="card stack">
            <h3>{t("overview.lastTriage")}</h3>
            {lastTriage ? (
              <>
                <div className="muted small">{formatDate(lastTriage.started, lang)}</div>
                <ReportCounts r={lastTriage} />
              </>
            ) : (
              <div className="muted">{t("overview.never")}</div>
            )}
          </div>
          <div className="card stack">
            <h3>{t("overview.lastScan")}</h3>
            {lastScan ? (
              <>
                <div className="muted small">{formatDate(lastScan.started, lang)}</div>
                <ReportCounts r={lastScan} />
              </>
            ) : (
              <div className="muted">{t("overview.never")}</div>
            )}
          </div>
          <div className="card stack" style={{ cursor: "pointer" }} onClick={() => go("quarantine")}>
            <h3 className="row">
              <ShieldAlert size={16} /> {t("overview.quarantine")}
            </h3>
            <div style={{ fontSize: 22, fontWeight: 650 }}>
              {quarantineCount} <span className="muted small">{filesWord(quarantineCount, lang)}</span>
            </div>
          </div>
        </div>

        <DbCard />
      </div>
    </>
  );
}

function ReportCounts({ r }: { r: { alerts: number; warns: number; infos: number } }) {
  const findings = [
    ...Array(r.alerts).fill({ severity: "ALERT" }),
    ...Array(r.warns).fill({ severity: "WARN" }),
    ...Array(r.infos).fill({ severity: "INFO" }),
  ];
  return <Counts findings={findings} />;
}
