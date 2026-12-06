import { useEffect, useState } from "react";
import { Activity, ArrowLeft, FileSearch } from "lucide-react";
import { api, errorText, type Report, type ReportEntry } from "../api";
import { Counts, FindingList } from "../components";
import { formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

export function Reports() {
  const { t, lang } = useI18n();
  const { reports, refreshReports } = useStore();
  const [open, setOpen] = useState<{ entry: ReportEntry; report: Report } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(refreshReports, [refreshReports]);

  const show = async (entry: ReportEntry) => {
    setErr(null);
    try {
      setOpen({ entry, report: await api.reportLoad(entry.id) });
    } catch (e) {
      setErr(errorText(e));
    }
  };

  if (open) {
    const kind = open.entry.kind === "triage" ? t("reports.triage") : t("reports.fileScan");
    return (
      <>
        <div className="page-head">
          <button className="btn ghost sm" onClick={() => setOpen(null)} style={{ marginBottom: 12 }}>
            <ArrowLeft size={14} /> {t("reports.back")}
          </button>
          <h1>{kind}</h1>
          <p>
            {formatDate(open.report.started, lang)} · {open.report.system.computer_name} · smoky{" "}
            {open.report.smoky_version}
          </p>
        </div>
        <FindingList findings={open.report.findings} reportPath={open.entry.path} />
      </>
    );
  }

  return (
    <>
      <div className="page-head">
        <h1>{t("reports.title")}</h1>
        <p>{t("reports.subtitle")}</p>
      </div>
      {err && <div className="banner error">{err}</div>}
      {reports.length === 0 ? (
        <div className="card muted">{t("reports.empty")}</div>
      ) : (
        <div className="list">
          {reports.map((r) => (
            <div className="item click" key={r.id} onClick={() => show(r)}>
              {r.kind === "triage" ? <Activity size={18} className="muted" /> : <FileSearch size={18} className="muted" />}
              <div className="grow">
                <div>{r.kind === "triage" ? t("reports.triage") : t("reports.fileScan")}</div>
                <div className="muted small">{formatDate(r.started, lang)}</div>
              </div>
              <Counts
                findings={[
                  ...Array(r.alerts).fill({ severity: "ALERT" }),
                  ...Array(r.warns).fill({ severity: "WARN" }),
                  ...Array(r.infos).fill({ severity: "INFO" }),
                ]}
              />
            </div>
          ))}
        </div>
      )}
    </>
  );
}
