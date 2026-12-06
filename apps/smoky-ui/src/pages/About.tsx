import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import { useEffect, useState } from "react";
import { api, errorText, type ClamInfo, type McpStatus, type ShellStatus } from "../api";
import logo from "../assets/logo.png";
import { useI18n, type Lang } from "../i18n";
import { useStore } from "../store";
import type { Settings } from "../api";

const REPO = "https://github.com/digital-bombyx/smoky";

export function About() {
  const { t, lang, setLang } = useI18n();
  const { info } = useStore();
  return (
    <>
      <div className="page-head row" style={{ gap: 18 }}>
        <img src={logo} width={72} height={72} alt="" style={{ filter: "drop-shadow(0 0 16px rgba(224,16,58,.45))" }} />
        <div>
          <h1>smoky {info?.version}</h1>
          <p>{t("about.text")}</p>
        </div>
      </div>
      <div className="stack">
        <div className="card kv">
          <div className="k">{t("about.language")}</div>
          <div>
            <select value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
              <option value="en">English</option>
              <option value="ru">Русский</option>
            </select>
          </div>
          <div className="k">{t("about.shell")}</div>
          <ShellMenu />
          <div className="k">{t("about.rep")}</div>
          <ReputationSettings />
          <div className="k">ClamAV</div>
          <ClamavSettings />
          <div className="k">{t("about.ai")}</div>
          <McpSettings />
          {info && (
            <>
              <div className="k">{t("about.dataDir")}</div>
              <div>
                <a className="link mono" onClick={() => revealItemInDir(info.data_dir)}>
                  {info.data_dir}
                </a>{" "}
                <span className="muted small">({info.portable ? t("about.portable") : t("about.installed")})</span>
              </div>
              <div className="k">Windows</div>
              <div>
                {info.os} · {info.computer_name} · {info.user}
              </div>
            </>
          )}
          <div className="k">{t("about.license")}</div>
          <div>
            GPL-3.0 + NOTICE ·{" "}
            <a className="link" onClick={() => openUrl(REPO)}>
              smoky by digital-bombyx
            </a>
          </div>
          <div className="k">{t("about.thanks")}</div>
          <div className="muted">
            <a className="link" onClick={() => openUrl("https://github.com/VirusTotal/yara-x")}>
              YARA-X
            </a>{" "}
            ·{" "}
            <a className="link" onClick={() => openUrl("https://github.com/YARAHQ/yara-forge")}>
              YARA Forge
            </a>{" "}
            ·{" "}
            <a className="link" onClick={() => openUrl("https://attack.mitre.org/")}>
              MITRE ATT&CK
            </a>{" "}
            ·{" "}
            <a className="link" onClick={() => openUrl("https://v2.tauri.app/")}>
              Tauri
            </a>
          </div>
        </div>
      </div>
    </>
  );
}

/** Пункт «Проверить в smoky» в контекстном меню проводника. */
function ShellMenu() {
  const { t, lang } = useI18n();
  const [st, setSt] = useState<ShellStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const refresh = () => api.shellStatus().then(setSt).catch((e) => setErr(errorText(e)));
  useEffect(() => {
    refresh();
  }, []);
  // Подпись пункта — на языке интерфейса: при смене языка переписываем
  useEffect(() => {
    if (st?.registered && !st.other_exe) api.shellRegister(lang).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);
  const toggle = async (on: boolean) => {
    setErr(null);
    try {
      await (on ? api.shellRegister(lang) : api.shellUnregister());
    } catch (e) {
      setErr(errorText(e));
    }
    refresh();
  };
  const on = !!st?.registered && !st.other_exe;
  return (
    <div className="stack" style={{ gap: 4 }}>
      <label className="check">
        <input type="checkbox" checked={on} disabled={!st} onChange={(e) => toggle(e.target.checked)} />
        {t("about.shellItem")}
      </label>
      {st?.other_exe && <div className="small" style={{ color: "var(--warn)" }}>{t("about.shellOther")}</div>}
      <div className="muted small">{t("about.shellHint")}</div>
      {err && <div className="small" style={{ color: "var(--alert)" }}>{err}</div>}
    </div>
  );
}

/** Ключи MalwareBazaar и VirusTotal. */
function ReputationSettings() {
  const { t } = useI18n();
  const { settings, saveSettings } = useStore();
  const [draft, setDraft] = useState<Settings | null>(settings);
  const [state, setState] = useState<"idle" | "saved" | string>("idle");
  useEffect(() => {
    if (settings && !draft) setDraft(settings);
  }, [settings, draft]);
  if (!draft) return <div />;
  const set = (patch: Partial<Settings["reputation"]>) =>
    setDraft({ ...draft, reputation: { ...draft.reputation, ...patch } });
  const save = async () => {
    try {
      // Только свои поля: ClamAV сохраняется отдельно
      await saveSettings({ ...(settings ?? draft), reputation: draft.reputation, auto_lookup: draft.auto_lookup });
      setState("saved");
    } catch (e) {
      setState(errorText(e));
    }
  };
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="row" style={{ gap: 8 }}>
        <input
          type="password"
          className="input"
          placeholder={t("about.repMb")}
          value={draft.reputation.malwarebazaar}
          onChange={(e) => set({ malwarebazaar: e.target.value })}
        />
        <a className="link small" onClick={() => openUrl("https://auth.abuse.ch/").catch(() => {})}>
          auth.abuse.ch
        </a>
      </div>
      <div className="row" style={{ gap: 8 }}>
        <input
          type="password"
          className="input"
          placeholder={t("about.repVt")}
          value={draft.reputation.virustotal}
          onChange={(e) => set({ virustotal: e.target.value })}
        />
        <a className="link small" onClick={() => openUrl("https://www.virustotal.com/gui/my-apikey").catch(() => {})}>
          virustotal.com
        </a>
      </div>
      <label className="check">
        <input
          type="checkbox"
          checked={draft.auto_lookup}
          onChange={(e) => setDraft({ ...draft, auto_lookup: e.target.checked })}
        />
        {t("about.repAuto")}
      </label>
      <div className="row" style={{ gap: 10 }}>
        <button className="btn sm" onClick={save}>
          {t("about.save")}
        </button>
        {state === "saved" && <span className="small" style={{ color: "var(--clean)" }}>{t("about.saved")}</span>}
        {state !== "idle" && state !== "saved" && <span className="small" style={{ color: "var(--alert)" }}>{state}</span>}
      </div>
      <div className="muted small">{t("about.repHint")}</div>
    </div>
  );
}

/** ClamAV как второй движок проверки файлов. */
function ClamavSettings() {
  const { t } = useI18n();
  const { settings, saveSettings } = useStore();
  const [path, setPath] = useState<string | null>(null);
  const [found, setFound] = useState<ClamInfo | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (settings && path === null) setPath(settings.clamav.path);
  }, [settings, path]);
  const check = (p: string) => {
    setFound(undefined);
    api.clamavStatus(p).then(setFound).catch((e) => setErr(errorText(e)));
  };
  useEffect(() => {
    if (path !== null) check(path);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path === null]);
  if (!settings || path === null) return <div />;
  const save = async (clamav: Settings["clamav"]) => {
    try {
      setErr(null);
      await saveSettings({ ...settings, clamav });
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="stack" style={{ gap: 8 }}>
      <label className="check">
        <input
          type="checkbox"
          checked={settings.clamav.enabled}
          disabled={!found && !settings.clamav.enabled}
          onChange={(e) => save({ enabled: e.target.checked, path })}
        />
        {t("about.clamUse")}
      </label>
      <div className="small">
        {found === undefined ? (
          <span className="muted">…</span>
        ) : found ? (
          <>
            <span style={{ color: "var(--clean)" }}>{found.version}</span>
            <div className="muted mono">{found.path}</div>
          </>
        ) : (
          <span className="muted">
            {t("about.clamMissing")}{" "}
            <a className="link" onClick={() => openUrl("https://www.clamav.net/downloads").catch(() => {})}>
              clamav.net
            </a>
          </span>
        )}
      </div>
      <div className="row" style={{ gap: 8 }}>
        <input
          className="input"
          placeholder={t("about.clamPath")}
          value={path}
          onChange={(e) => setPath(e.target.value)}
        />
        <button
          className="btn sm"
          onClick={() => {
            check(path);
            save({ ...settings.clamav, path });
          }}
        >
          {t("about.clamCheck")}
        </button>
      </div>
      {err && <span className="small" style={{ color: "var(--alert)" }}>{err}</span>}
      <div className="muted small">{t("about.clamHint")}</div>
    </div>
  );
}

/** Подключение smoky к Claude Desktop / Claude Code по MCP. */
function McpSettings() {
  const { t } = useI18n();
  const [st, setSt] = useState<McpStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const refresh = () => api.mcpStatus().then(setSt).catch((e) => setErr(errorText(e)));
  useEffect(() => {
    refresh();
  }, []);
  if (!st) return <div className="muted small">{err ?? "…"}</div>;
  const toggle = async (on: boolean) => {
    try {
      setErr(null);
      if (on) await api.mcpConnect();
      else await api.mcpDisconnect();
      setNote(on ? t("about.aiRestart") : null);
      await refresh();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(st.claude_code_command);
      setNote(t("about.aiCopied"));
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="stack" style={{ gap: 8 }}>
      {st.claude_desktop ? (
        <label className="check">
          <input type="checkbox" checked={st.connected} onChange={(e) => toggle(e.target.checked)} />
          {t("about.aiDesktop")}
        </label>
      ) : (
        <div className="small muted">
          {t("about.aiNoDesktop")}{" "}
          <a className="link" onClick={() => openUrl("https://claude.ai/download").catch(() => {})}>
            claude.ai/download
          </a>
        </div>
      )}
      <div className="row" style={{ gap: 8 }}>
        <code className="small mono muted" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", minWidth: 0, flex: 1 }}>
          {st.claude_code_command}
        </code>
        <button className="btn sm" onClick={copy}>
          {t("about.aiCopy")}
        </button>
      </div>
      {note && <span className="small" style={{ color: "var(--clean)" }}>{note}</span>}
      {err && <span className="small" style={{ color: "var(--alert)" }}>{err}</span>}
      <div className="muted small">{t("about.aiHint")}</div>
    </div>
  );
}
