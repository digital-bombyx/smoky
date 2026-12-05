import { useCallback, useEffect, useState } from "react";
import { RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import { api, errorText, formatBytes, type QuarantineEntry } from "../api";
import { formatDate, useI18n } from "../i18n";
import { useStore } from "../store";

export function Quarantine() {
  const { t, lang } = useI18n();
  const { refreshQuarantine } = useStore();
  const [list, setList] = useState<QuarantineEntry[] | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .quarantineList()
      .then(setList)
      .catch((e) => setMsg({ ok: false, text: errorText(e) }));
    refreshQuarantine();
  }, [refreshQuarantine]);
  useEffect(load, [load]);

  const restore = async (id: string) => {
    try {
      const p = await api.quarantineRestore(id);
      setMsg({ ok: true, text: `${t("q.restored")} ${p}` });
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    }
    load();
  };
  const del = async (id: string) => {
    setConfirm(null);
    try {
      await api.quarantineDelete(id);
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    }
    load();
  };

  return (
    <>
      <div className="page-head">
        <h1>{t("q.title")}</h1>
        <p>{t("q.subtitle")}</p>
      </div>
      {msg && <div className={`banner ${msg.ok ? "" : "error"}`}>{msg.text}</div>}
      {list && list.length === 0 && (
        <div className="card row">
          <ShieldCheck size={18} style={{ color: "var(--clean)" }} /> {t("q.empty")}
        </div>
      )}
      {list && list.length > 0 && (
        <div className="list">
          {list.map((e) => (
            <div className="item" key={e.id}>
              <div className="grow">
                <div className="path mono">{e.original_path}</div>
                <div className="muted small" style={{ marginTop: 4 }}>
                  {formatDate(e.quarantined_at, lang)} · {formatBytes(e.size)} · {e.id.slice(0, 8)}
                  {e.detections.length > 0 && ` · ${e.detections.join(", ")}`}
                </div>
              </div>
              <button className="btn sm" onClick={() => restore(e.id)}>
                <RotateCcw size={14} /> {t("q.restore")}
              </button>
              {confirm === e.id ? (
                <>
                  <span className="small" style={{ color: "var(--alert)" }}>
                    {t("q.confirmDelete")}
                  </span>
                  <button className="btn sm danger" onClick={() => del(e.id)}>
                    {t("common.yes")}
                  </button>
                  <button className="btn sm" onClick={() => setConfirm(null)}>
                    {t("common.no")}
                  </button>
                </>
              ) : (
                <button className="btn sm danger" onClick={() => setConfirm(e.id)}>
                  <Trash2 size={14} /> {t("q.delete")}
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </>
  );
}
