import { useCallback, useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { ExternalLink, Loader2, RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import { api, errorText, type QuarantineEntry } from "../api";
import { ConfirmDialog, LinkButton } from "../components";
import { formatBytes, formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

type Pending =
  | { kind: "restore"; e: QuarantineEntry }
  | { kind: "delete"; e: QuarantineEntry }
  | { kind: "exists"; e: QuarantineEntry; path: string };

export function Quarantine() {
  const { t, te, lang } = useI18n();
  const { refreshQuarantine } = useStore();
  const [list, setList] = useState<QuarantineEntry[] | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);

  const load = useCallback(() => {
    api
      .quarantineList()
      .then(setList)
      .catch((e) => {
        setList([]);
        setMsg({ ok: false, text: errorText(e) });
      });
    refreshQuarantine();
  }, [refreshQuarantine]);
  useEffect(load, [load]);

  const restore = async (e: QuarantineEntry, to?: string) => {
    setPending(null);
    try {
      const p = await api.quarantineRestore(e.id, to);
      setMsg({ ok: true, text: t("q.restored", { path: p }) });
    } catch (err) {
      const text = errorText(err);
      // Файл с таким именем уже есть — предлагаем выбрать другое место
      if (text.startsWith("@q_exists|")) setPending({ kind: "exists", e, path: text.slice("@q_exists|".length) });
      else setMsg({ ok: false, text });
    }
    load();
  };
  const restoreAs = async (e: QuarantineEntry) => {
    setPending(null);
    const to = await save({ defaultPath: e.original_path }).catch(() => null);
    if (to) restore(e, to);
  };
  const del = async (e: QuarantineEntry) => {
    setPending(null);
    try {
      await api.quarantineDelete(e.id);
      setMsg({ ok: true, text: t("q.deleted") });
    } catch (err) {
      setMsg({ ok: false, text: errorText(err) });
    }
    load();
  };

  return (
    <>
      <div className="page-head">
        <h1>{t("q.title")}</h1>
        <p>{t("q.subtitle")}</p>
      </div>
      <div aria-live="polite">{msg && <div className={`banner ${msg.ok ? "ok" : "error"}`}>{te(msg.text)}</div>}</div>
      {list === null && (
        <div className="card row muted">
          <Loader2 size={16} className="spin" /> {t("q.loading")}
        </div>
      )}
      {list && list.length === 0 && (
        <div className="card row">
          <ShieldCheck size={18} style={{ color: "var(--clean)" }} aria-hidden /> {t("q.empty")}
        </div>
      )}
      {list && list.length > 0 && (
        <div className="list">
          {list.map((e) => (
            <div className="item" key={e.id}>
              <div className="grow">
                <div className="path mono">{e.original_path}</div>
                <div className="muted small" style={{ marginTop: 4 }}>
                  {formatDate(e.quarantined_at, lang)} · {formatBytes(e.size, lang)}
                  {e.detections.length > 0 && ` · ${e.detections.join(", ")}`}
                </div>
              </div>
              <button className="btn sm" onClick={() => setPending({ kind: "restore", e })}>
                <RotateCcw size={14} /> {t("q.restore")}
              </button>
              <button className="btn sm danger" onClick={() => setPending({ kind: "delete", e })}>
                <Trash2 size={14} /> {t("q.delete")}
              </button>
            </div>
          ))}
        </div>
      )}

      {pending?.kind === "restore" && (
        <ConfirmDialog
          title={t("q.confirmRestoreTitle")}
          confirm={t("q.confirmRestore")}
          danger
          onConfirm={() => restore(pending.e)}
          onCancel={() => setPending(null)}
        >
          <p>{t("q.confirmRestoreText", { path: pending.e.original_path })}</p>
          {pending.e.detections.length > 0 && (
            <p className="small">{t("q.confirmRestoreRules", { rules: pending.e.detections.join(", ") })}</p>
          )}
          <LinkButton href={`https://www.virustotal.com/gui/file/${pending.e.sha256}`}>
            {t("q.checkVt")} <ExternalLink size={12} aria-hidden />
          </LinkButton>
        </ConfirmDialog>
      )}
      {pending?.kind === "exists" && (
        <ConfirmDialog
          title={t("q.existsTitle")}
          confirm={t("q.restoreAs")}
          onConfirm={() => restoreAs(pending.e)}
          onCancel={() => setPending(null)}
        >
          <p>{t("q.existsText", { path: pending.path })}</p>
        </ConfirmDialog>
      )}
      {pending?.kind === "delete" && (
        <ConfirmDialog
          title={t("q.confirmDeleteTitle")}
          confirm={t("q.confirmDelete")}
          danger
          onConfirm={() => del(pending.e)}
          onCancel={() => setPending(null)}
        >
          <p>{t("q.confirmDeleteText", { path: pending.e.original_path })}</p>
        </ConfirmDialog>
      )}
    </>
  );
}
