import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  File,
  FilePlus,
  FolderOpen,
  FolderPlus,
  Loader2,
  Play,
  ShieldCheck,
  ShieldX,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { api, errorText, formatBytes, type Detection } from "../api";
import { DbStaleBanner, FindingList, Progress, SevPill } from "../components";
import { filesWord, useI18n } from "../i18n";
import { useStore } from "../store";
import { DbCard } from "./Overview";

function DetectionItem({ d }: { d: Detection }) {
  const { t } = useI18n();
  const { refreshQuarantine } = useStore();
  const [state, setState] = useState<"idle" | "busy" | "done">("idle");
  const [err, setErr] = useState<string | null>(null);
  const quarantine = async () => {
    setState("busy");
    setErr(null);
    try {
      await api.quarantineFile(
        d.path,
        d.matches.map((m) => m.rule),
      );
      setState("done");
      refreshQuarantine();
    } catch (e) {
      setErr(errorText(e));
      setState("idle");
    }
  };
  return (
    <div className={`finding ${d.severity}`}>
      <div className="head" style={{ cursor: "default" }}>
        <SevPill sev={d.severity} />
        <div className="msg">
          <div className="text path mono">{d.path}</div>
          <div className="cat" style={{ marginTop: 4 }}>
            {formatBytes(d.size)} · SHA-256 {d.sha256.slice(0, 16)}… ·{" "}
            {d.signature?.trusted ? `${t("scan.signedBy")} ${d.signature.signer}` : t("scan.unsigned")}
          </div>
        </div>
        <div className="row" style={{ flexWrap: "nowrap" }}>
          <button className="btn sm ghost" onClick={() => revealItemInDir(d.path)} disabled={state === "done"}>
            <FolderOpen size={14} />
          </button>
          <button className="btn sm danger" onClick={quarantine} disabled={state !== "idle"}>
            {state === "busy" ? <Loader2 size={14} className="spin" /> : null}
            {state === "done" ? t("scan.quarantined") : t("scan.toQuarantine")}
          </button>
        </div>
      </div>
      <div className="body">
        {d.matches.map((m) => (
          <div key={`${m.namespace}:${m.rule}`} className="small" style={{ marginBottom: 4 }}>
            <span className="pill tag">{m.score}</span> <b>{m.rule}</b>
            {m.description && <span className="muted"> — {m.description}</span>}
          </div>
        ))}
        {err && <div style={{ color: "var(--alert)" }}>{err}</div>}
      </div>
    </div>
  );
}

export function Scan() {
  const { t, lang } = useI18n();
  const { info, scan, addTargets, setTargets, setScanQuarantine, runScan, cancelScan } = useStore();
  const [over, setOver] = useState(false);

  useEffect(() => {
    const p = getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "over" || e.payload.type === "enter") setOver(true);
      else if (e.payload.type === "leave") setOver(false);
      else if (e.payload.type === "drop") {
        setOver(false);
        if (e.payload.paths.length) addTargets(e.payload.paths);
      }
    });
    return () => {
      p.then((f) => f());
    };
  }, [addTargets]);

  const pick = async (directory: boolean) => {
    const sel = await open({ multiple: true, directory });
    if (!sel) return;
    addTargets(Array.isArray(sel) ? sel : [sel]);
  };

  const r = scan.result;
  const detections: Detection[] = r
    ? r.report.findings
        .filter((f) => f.category === "File Scan" && f.data && (f.data as Detection).path)
        .map((f) => f.data as Detection)
    : [];
  const other = r ? r.report.findings.filter((f) => !(f.category === "File Scan" && f.data && (f.data as Detection).path)) : [];
  const p = scan.progress;

  return (
    <>
      <div className="page-head">
        <h1>{t("scan.title")}</h1>
        <p>{t("scan.subtitle")}</p>
      </div>
      <DbStaleBanner />
      <div className="stack">
        <div className="card stack">
          <div className="row">
            <button className="btn" onClick={() => pick(false)} disabled={scan.running}>
              <FilePlus size={15} /> {t("scan.addFiles")}
            </button>
            <button className="btn" onClick={() => pick(true)} disabled={scan.running}>
              <FolderPlus size={15} /> {t("scan.addFolder")}
            </button>
            {scan.targets.length > 0 && (
              <button className="btn ghost" onClick={() => setTargets([])} disabled={scan.running}>
                <Trash2 size={15} /> {t("scan.clear")}
              </button>
            )}
          </div>

          {scan.targets.length === 0 ? (
            <div className={`dropzone ${over ? "over" : ""}`}>
              {over ? t("scan.drop") : t("scan.empty")}
              {!over && info?.is_admin && <div className="small muted">{t("scan.dropAdmin")}</div>}
            </div>
          ) : (
            <div className={`targets ${over ? "dropzone over" : ""}`}>
              {scan.targets.map((p) => (
                <div className="t" key={p}>
                  <File size={14} className="muted" />
                  <span className="path mono">{p}</span>
                  {!scan.running && (
                    <button onClick={() => setTargets(scan.targets.filter((x) => x !== p))} aria-label="Remove">
                      <X size={14} />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="row between">
            <label className="check">
              <input
                type="checkbox"
                checked={scan.quarantine}
                onChange={(e) => setScanQuarantine(e.target.checked)}
                disabled={scan.running}
              />
              {t("scan.quarantine")}
            </label>
            {scan.running ? (
              <button className="btn" onClick={cancelScan}>
                <Square size={13} /> {t("scan.cancel")}
              </button>
            ) : (
              <button className="btn primary" onClick={runScan} disabled={scan.targets.length === 0}>
                <Play size={15} /> {t("scan.start")}
              </button>
            )}
          </div>

          {scan.running && (
            <div className="stack" style={{ gap: 8 }}>
              <Progress value={p && p.total ? p.done / p.total : 0} indeterminate={!p} />
              <div className="muted small path mono">
                {p ? `${p.done} / ${p.total} · ${p.file}` : "…"}
              </div>
            </div>
          )}
          {scan.error && <div style={{ color: "var(--alert)" }}>{scan.error}</div>}
        </div>

        {r && (
          <>
            <div className="card big-result">
              <div className={`icon ${detections.length ? "bad" : "clean"}`}>
                {detections.length ? <ShieldX size={24} /> : <ShieldCheck size={24} />}
              </div>
              <div>
                <h2>{detections.length ? `${t("scan.detections")}: ${detections.length}` : t("scan.clean")}</h2>
                <div className="muted small">
                  {t("scan.scanned")} {r.files_scanned} {filesWord(r.files_scanned, lang)} · {formatBytes(r.bytes_scanned)}
                  {r.skipped > 0 && ` · ${t("scan.skipped")} ${r.skipped}`}
                </div>
                {r.cancelled && <div style={{ color: "var(--warn)" }}>{t("scan.cancelled")}</div>}
              </div>
            </div>
            {detections.map((d) => (
              <DetectionItem key={d.path} d={d} />
            ))}
            <FindingList findings={other} reportPath={r.report_path} />
          </>
        )}

        {!r && !scan.running && <DbCard />}
      </div>
    </>
  );
}
