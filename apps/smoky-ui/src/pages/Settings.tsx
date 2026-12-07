// Настройки: язык и меню проводника, онлайн-проверка хэшей, ClamAV,
// ИИ-ассистент, доверенное. Всё сохраняется сразу.
import { useEffect, useId, useState, type ReactNode } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Eye, EyeOff, Loader2, Trash2 } from "lucide-react";
import { api, errorText, type ClamInfo, type KeyService, type McpStatus, type ShellStatus } from "../api";
import { ConfirmDialog, ErrorLine, LinkButton, SavedMark, verdictView } from "../components";
import { formatDay, plural, useI18n, type Lang } from "../i18n";
import { useStore } from "../store";

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section className="card stack settings-section" id={id} aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`}>{title}</h2>
      {children}
    </section>
  );
}

export function Settings() {
  const { t } = useI18n();
  return (
    <>
      <div className="page-head">
        <h1>{t("settings.title")}</h1>
        <p>{t("settings.subtitle")}</p>
      </div>
      <div className="stack">
        <Section id="general" title={t("settings.general")}>
          <General />
        </Section>
        <Section id="online" title={t("settings.online")}>
          <ReputationSettings />
        </Section>
        <Section id="clamav" title={t("settings.clamav")}>
          <ClamavSettings />
        </Section>
        <Section id="ai" title={t("settings.ai")}>
          <McpSettings />
        </Section>
        <Section id="trusted" title={t("settings.trusted")}>
          <TrustedList />
        </Section>
      </div>
    </>
  );
}

function General() {
  const { t, lang, setLang } = useI18n();
  return (
    <div className="stack">
      <div className="field">
        <label htmlFor="lang">{t("settings.language")}</label>
        <select id="lang" value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
          <option value="en">English</option>
          <option value="ru">Русский</option>
        </select>
      </div>
      <div className="field">
        <div className="label">{t("settings.shell")}</div>
        <ShellMenu />
      </div>
    </div>
  );
}

/** Пункт «Проверить в smoky» в контекстном меню проводника. */
function ShellMenu() {
  const { t, lang } = useI18n();
  const [st, setSt] = useState<ShellStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(0);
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
      setSaved(Date.now());
    } catch (e) {
      setErr(errorText(e));
    }
    refresh();
  };
  const on = !!st?.registered && !st.other_exe;
  return (
    <div className="stack" style={{ gap: 4 }}>
      <div className="row" style={{ gap: 10 }}>
        <label className="check">
          <input type="checkbox" checked={on} disabled={!st} onChange={(e) => toggle(e.target.checked)} aria-describedby="shell-hint" />
          {t("settings.shellItem")}
        </label>
        <SavedMark show={saved} />
      </div>
      {st?.other_exe && <div className="small" style={{ color: "var(--warn)" }}>{t("settings.shellOther")}</div>}
      <div className="muted small" id="shell-hint">
        {t("settings.shellHint")}
      </div>
      <ErrorLine text={err} />
    </div>
  );
}

/** Поле ключа: сам ключ в окно не приходит, только «задан ••••1234». */
function KeyField({ service, label, getUrl }: { service: KeyService; label: string; getUrl: string }) {
  const { t, lang } = useI18n();
  const { settings, saveSettings } = useStore();
  const id = useId();
  const st = settings?.reputation[service];
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [shown, setShown] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [check, setCheck] = useState<{ ok: boolean; text: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(0);

  const save = async (value: string) => {
    setErr(null);
    setCheck(null);
    try {
      await saveSettings({ [service]: value });
      setEditing(false);
      setDraft("");
      setShown(null);
      setSaved(Date.now());
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const reveal = async () => {
    if (shown !== null) return setShown(null);
    try {
      setShown(await api.settingsRevealKey(service));
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const verify = async () => {
    setBusy(true);
    setCheck(null);
    setErr(null);
    try {
      const v = await api.settingsCheckKey(service);
      const name = service === "malwarebazaar" ? "MalwareBazaar" : "VirusTotal";
      setCheck(v.status === "error" ? { ok: false, text: verdictView(v, name, t, lang).text } : { ok: true, text: t("settings.keyOk") });
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  if (!st) return null;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {st.set && !editing ? (
        <div className="row" style={{ gap: 8 }}>
          <span className="mono small key-status" id={id}>
            {shown ?? t("settings.keySet", { last4: st.last4 })}
          </span>
          <button className="btn sm ghost" onClick={reveal} aria-pressed={shown !== null}>
            {shown !== null ? <EyeOff size={14} /> : <Eye size={14} />}
            {shown !== null ? t("settings.keyHide") : t("settings.keyShow")}
          </button>
          <button className="btn sm" onClick={verify} disabled={busy}>
            {busy && <Loader2 size={14} className="spin" />}
            {t("settings.keyCheck")}
          </button>
          <button className="btn sm ghost" onClick={() => setEditing(true)}>
            {t("settings.keyChange")}
          </button>
          <button className="btn sm ghost danger" onClick={() => save("")}>
            <Trash2 size={14} /> {t("settings.keyDelete")}
          </button>
          <SavedMark show={saved} />
        </div>
      ) : (
        <form
          className="row"
          style={{ gap: 8 }}
          onSubmit={(e) => {
            e.preventDefault();
            if (draft.trim()) save(draft);
          }}
        >
          <input
            id={id}
            type="password"
            className="input"
            autoComplete="off"
            spellCheck={false}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            aria-describedby={`${id}-hint`}
          />
          <button className="btn sm" type="submit" disabled={!draft.trim()}>
            {t("settings.keySave")}
          </button>
          {editing && (
            <button className="btn sm ghost" type="button" onClick={() => setEditing(false)}>
              {t("settings.keyCancel")}
            </button>
          )}
          <SavedMark show={saved} />
        </form>
      )}
      <div className="muted small" id={`${id}-hint`}>
        {!st.set && `${t("settings.keyNotSet")} · `}
        <LinkButton href={getUrl}>{t("settings.repGetKey")}</LinkButton>
      </div>
      {check && (
        <div className="small" role="status" style={{ color: check.ok ? "var(--clean)" : "var(--warn)" }}>
          {check.text}
        </div>
      )}
      <ErrorLine text={err} />
    </div>
  );
}

function ReputationSettings() {
  const { t } = useI18n();
  const { settings, saveSettings } = useStore();
  const [saved, setSaved] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  if (!settings) return <div className="muted small">{t("common.loading")}</div>;
  return (
    <div className="stack">
      <KeyField service="malwarebazaar" label={t("settings.repMb")} getUrl="https://auth.abuse.ch/" />
      <KeyField service="virustotal" label={t("settings.repVt")} getUrl="https://www.virustotal.com/gui/my-apikey" />
      <div className="row" style={{ gap: 10 }}>
        <label className="check">
          <input
            type="checkbox"
            checked={settings.auto_lookup}
            onChange={async (e) => {
              setErr(null);
              try {
                await saveSettings({ auto_lookup: e.target.checked });
                setSaved(Date.now());
              } catch (x) {
                setErr(errorText(x));
              }
            }}
          />
          {t("settings.repAuto")}
        </label>
        <SavedMark show={saved} />
      </div>
      <ErrorLine text={err} />
      <div className="muted small">{t("settings.repHint")}</div>
    </div>
  );
}

/** «ClamAV 1.4.1/27482/Fri Dec  5 09:32:00 2025» → версия, номер и дата базы. */
function parseClamVersion(v: string): { engine: string; db?: string; date?: Date } {
  const m = /^ClamAV\s+([^/]+)(?:\/(\d+)\/(.+))?$/.exec(v.trim());
  if (!m) return { engine: v };
  const date = m[3] ? new Date(m[3].replace(/\s+/g, " ")) : undefined;
  return { engine: m[1], db: m[2], date: date && !Number.isNaN(date.getTime()) ? date : undefined };
}

/** ClamAV как второй движок проверки файлов. */
function ClamavSettings() {
  const { t, lang } = useI18n();
  const { settings, saveSettings } = useStore();
  const [path, setPath] = useState<string | null>(null);
  const [found, setFound] = useState<ClamInfo | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const [notFoundAt, setNotFoundAt] = useState(false);
  const [saved, setSaved] = useState(0);
  useEffect(() => {
    if (settings && path === null) setPath(settings.clamav.path);
  }, [settings, path]);
  const detect = async (p: string) => {
    setFound(undefined);
    setErr(null);
    try {
      const f = await api.clamavStatus(p);
      setFound(f);
      return f;
    } catch (e) {
      setFound(null);
      setErr(errorText(e));
      return null;
    }
  };
  useEffect(() => {
    if (path !== null) detect(path);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path === null]);
  if (!settings || path === null) return <div className="muted small">{t("common.loading")}</div>;

  const save = async (clamav: { enabled: boolean; path: string }) => {
    try {
      setErr(null);
      await saveSettings({ clamav });
      setSaved(Date.now());
    } catch (e) {
      setErr(errorText(e));
    }
  };
  // Путь сохраняем, только если по нему нашёлся clamscan (или он пустой)
  const findAndSave = async (p: string) => {
    setNotFoundAt(false);
    const f = await detect(p);
    if (f || p.trim() === "") save({ ...settings.clamav, path: p });
    else setNotFoundAt(true);
  };
  const browse = async () => {
    const sel = await open({ multiple: false, directory: false, filters: [{ name: "clamscan", extensions: ["exe"] }] }).catch(
      () => null,
    );
    if (typeof sel === "string") {
      setPath(sel);
      findAndSave(sel);
    }
  };

  const ver = found ? parseClamVersion(found.version) : null;
  const ageDays = ver?.date ? Math.floor((Date.now() - ver.date.getTime()) / 86400000) : null;
  const disabled = !found && !settings.clamav.enabled;

  return (
    <div className="stack">
      <div className="row" style={{ gap: 10 }}>
        <label className="check" title={disabled ? t("settings.clamDisabledHint") : undefined}>
          <input
            type="checkbox"
            checked={settings.clamav.enabled}
            disabled={disabled}
            aria-describedby="clam-dis"
            onChange={(e) => save({ enabled: e.target.checked, path })}
          />
          {t("settings.clamUse")}
        </label>
        <SavedMark show={saved} />
      </div>
      {disabled && found !== undefined && (
        <div className="muted small" id="clam-dis">
          {t("settings.clamDisabledHint")}
        </div>
      )}
      <div className="small" aria-live="polite">
        {found === undefined ? (
          <span className="muted row">
            <Loader2 size={13} className="spin" /> {t("common.loading")}
          </span>
        ) : found && ver ? (
          <>
            <span style={{ color: "var(--clean)" }}>{t("settings.clamFound", { version: ver.engine })}</span>
            {ver.db && (
              <span className="muted">
                {" · "}
                {t("settings.clamDb", { db: ver.db, date: ver.date ? formatDay(ver.date.toISOString(), lang) : "—" })}
              </span>
            )}
            {ageDays != null && ageDays >= 3 && (
              <div style={{ color: "var(--warn)" }}>
                {t("settings.clamDbOld", { n: ageDays, days: plural(ageDays, "day", lang) })}
              </div>
            )}
            <div className="muted mono">{found.path}</div>
          </>
        ) : (
          <span className="muted">
            {t("settings.clamMissing")} <LinkButton href="https://www.clamav.net/downloads">clamav.net</LinkButton>
          </span>
        )}
      </div>
      <div className="field">
        <label htmlFor="clam-path">{t("settings.clamPath")}</label>
        <form
          className="row"
          style={{ gap: 8 }}
          onSubmit={(e) => {
            e.preventDefault();
            findAndSave(path);
          }}
        >
          <input
            id="clam-path"
            className="input grow-input"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            aria-describedby="clam-path-hint"
            spellCheck={false}
          />
          <button className="btn sm" type="button" onClick={browse}>
            {t("settings.clamBrowse")}
          </button>
          <button className="btn sm" type="submit">
            {t("settings.clamCheck")}
          </button>
        </form>
        <div className="muted small" id="clam-path-hint">
          {t("settings.clamPathHint")}
        </div>
        {notFoundAt && (
          <div className="small" style={{ color: "var(--warn)" }} role="status">
            {t("settings.clamNotFoundAt")}
          </div>
        )}
      </div>
      <ErrorLine text={err} />
      <div className="muted small">{t("settings.clamHint")}</div>
    </div>
  );
}

/** Подключение smoky к Claude Desktop / Claude Code по MCP. */
function McpSettings() {
  const { t } = useI18n();
  const [st, setSt] = useState<McpStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  // Какой клиент подключаем: включение — только после подтверждения
  const [confirm, setConfirm] = useState<"desktop" | "code" | null>(null);
  const refresh = () => api.mcpStatus().then(setSt).catch((e) => setErr(errorText(e)));
  useEffect(() => {
    refresh();
  }, []);
  if (!st)
    return err ? <ErrorLine text={err} /> : <div className="muted small">{t("common.loading")}</div>;
  const toggle = async (target: "desktop" | "code", on: boolean) => {
    setConfirm(null);
    try {
      setErr(null);
      if (target === "desktop") await (on ? api.mcpConnect() : api.mcpDisconnect());
      else await (on ? api.mcpCodeConnect() : api.mcpCodeDisconnect());
      setNote(on ? t(target === "desktop" ? "settings.aiRestart" : "settings.aiCodeRestart") : null);
      await refresh();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(st.claude_code_command);
      setNote(t("settings.aiCopied"));
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="stack">
      <div className="muted small">{t("settings.aiConfirmText")}</div>
      {st.claude_desktop ? (
        <label className="check">
          <input
            type="checkbox"
            checked={st.connected}
            onChange={(e) => (e.target.checked ? setConfirm("desktop") : toggle("desktop", false))}
          />
          {t("settings.aiDesktop")}
        </label>
      ) : (
        <div className="small muted">
          {t("settings.aiNoDesktop")} <LinkButton href="https://claude.ai/download">claude.ai/download</LinkButton>
        </div>
      )}
      {st.claude_code && (
        <label className="check">
          <input
            type="checkbox"
            checked={st.code_connected}
            onChange={(e) => (e.target.checked ? setConfirm("code") : toggle("code", false))}
          />
          {t("settings.aiCode")}
        </label>
      )}
      <div className="row" style={{ gap: 8 }}>
        <code className="small mono muted cmd" title={st.claude_code_command}>
          {st.claude_code_command}
        </code>
        <button className="btn sm" onClick={copy}>
          {t("settings.aiCopy")}
        </button>
      </div>
      <div aria-live="polite">{note && <span className="small" style={{ color: "var(--clean)" }}>{note}</span>}</div>
      <ErrorLine text={err} />
      <div className="muted small">{t("settings.aiHint")}</div>
      {confirm && (
        <ConfirmDialog
          title={t("settings.aiConfirmTitle")}
          confirm={t("settings.aiConfirm")}
          onConfirm={() => toggle(confirm, true)}
          onCancel={() => setConfirm(null)}
        >
          <p>{t("settings.aiConfirmText")}</p>
          <p className="muted small">{t("settings.aiHint")}</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

function TrustedList() {
  const { t } = useI18n();
  const { settings, setTrusted } = useStore();
  const [err, setErr] = useState<string | null>(null);
  if (!settings) return <div className="muted small">{t("common.loading")}</div>;
  if (settings.trusted.length === 0) return <div className="muted small">{t("settings.trustedEmpty")}</div>;
  return (
    <div className="list">
      {settings.trusted.map((x) => (
        <div className="item" key={x.key}>
          <span className="pill tag">{x.key.startsWith("sha256:") ? t("settings.trustedFile") : t("settings.trustedFinding")}</span>
          <span className="grow path small">{x.label || x.key}</span>
          <button
            className="btn sm ghost"
            onClick={() => setTrusted(x, false).catch((e) => setErr(errorText(e)))}
            aria-label={`${t("settings.trustedRemove")}: ${x.label}`}
          >
            {t("settings.trustedRemove")}
          </button>
        </div>
      ))}
      <ErrorLine text={err} />
    </div>
  );
}
