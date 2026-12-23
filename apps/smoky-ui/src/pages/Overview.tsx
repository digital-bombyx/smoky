import { useState } from "react";
import { Activity, ArrowRight, Bug, ChevronDown, ChevronRight, Database, FileSearch, ListX, Loader2, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, ShieldX, TriangleAlert } from "lucide-react";
import type { ReportEntry } from "../api";
import { ClamDbUpdate, CLAM_STALE_DAYS, Counts, ErrorLine, Handled, LinkButton, LogLine, MissingData, openCounts, parseClamVersion } from "../components";
import { filesWord, formatDate, formatDay, plural, useI18n } from "../i18n";
import { useNav } from "../nav";
import { useStore } from "../store";

/** База сигнатур: размер, дата загрузки, обновление. */
export function DbCard() {
  const { t, lang, num } = useI18n();
  const { db, dbError, dbFresh, updating, updatingLists, updateLog, updateDb } = useStore();
  // Пока пользователь не выбрал сам — установленный набор: иначе «Обновить»
  // молча заменило бы full или extended на core
  const [picked, setPkg] = useState<string | null>(null);
  const pkg = picked ?? db?.package ?? "core";
  const days =
    db?.age_days == null
      ? ""
      : db.age_days === 0
        ? t("db.today")
        : t("db.daysAgo", { n: db.age_days, days: plural(db.age_days, "day", lang) });
  return (
    <details className="rule-row">
      <summary>
        <Database size={17} aria-hidden />
        <span>{t("overview.db")}</span>
        <span className="rule-meta">
          {dbError ? <span className="error-text">{t(db && !db.builtin_only ? "db.listsFailed" : "overview.failed")}</span> :
            updating ? t("db.updating") : !db ? t("db.loading") :
            db.builtin_only ? <span className="needs-update">{t("db.builtin")}</span> :
            db.stale ? <span className="needs-update">{t("overview.stale")}</span> :
            <>{num(db.rule_count)} {t("db.rules")} · {formatDay(db.downloaded, lang)}</>}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        {db && !db.builtin_only && <span className="pill tag">{db.package} · {db.version}</span>}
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
                <div className="big-num">
                  {num(db.rule_count)} <span className="muted small">{t("db.rules")}</span>
                </div>
                <div className="small" style={{ color: db.stale ? "var(--warn)" : "var(--muted)" }}>
                  {t("db.downloaded", { date: formatDay(db.downloaded, lang), days })}
                </div>
                {db.checked && <div className="muted small">{t("db.checked", { date: formatDay(db.checked, lang) })}</div>}
              </>
            )}
          </div>
        )}
        <ErrorLine text={dbError} />
        <div className="row">
          <label className="sr-only" htmlFor="db-pkg">
            {t("db.package")}
          </label>
          <select id="db-pkg" value={pkg} onChange={(e) => setPkg(e.target.value)} disabled={updating}>
            <option value="core">{t("db.core")}</option>
            <option value="extended">{t("db.extended")}</option>
            <option value="full">{t("db.full")}</option>
          </select>
          <button className={`btn ${db?.stale ? "primary" : ""}`} onClick={() => updateDb(pkg)} disabled={updating || updatingLists}>
            <RefreshCw size={14} className={updating ? "spin" : ""} />
            {updating ? t("db.updating") : t("db.update")}
          </button>
          {!updating && dbFresh && <span className="muted small">{t("db.fresh")}</span>}
        </div>
        {updating && <LogLine text={updateLog[updateLog.length - 1]} />}
      </div>
    </details>
  );
}

/** Списки угроз abuse.ch стареют быстрее правил: адреса меняются. */
const LISTS_STALE_DAYS = 14;

/** Списки угроз abuse.ch: дата, состав, ошибка последнего обновления. */
export function ListsCard() {
  const { t, te, lang, num } = useI18n();
  const nav = useNav();
  const { db, settings, updating, updatingLists, updateLog, updateDb } = useStore();
  const ioc = db?.ioc;
  const busy = updatingLists;
  const failed = ioc?.sources.filter((s) => s.error) ?? [];
  const allFailed = !!ioc && ioc.sources.length > 0 && failed.length === ioc.sources.length;
  const stale = !!ioc?.updated && Date.now() - new Date(ioc.updated).getTime() > LISTS_STALE_DAYS * 86400000;
  const noKey = !!settings && !settings.reputation.malwarebazaar.set;
  return (
    <details className="rule-row">
      <summary>
        <ListX size={17} aria-hidden />
        <span>{t("db.lists")}</span>
        <span className="rule-meta">
          {busy ? t("db.updating") : !ioc ? t("db.loading") :
            allFailed ? <span className="needs-update">{t("db.listsFailed")}</span> :
            !ioc.updated ? <span className="needs-update">{t("db.listsNone")}</span> :
            failed.length ? <span className="needs-update">{t("db.listsPartial")}</span> :
            stale ? <span className="needs-update">{t("overview.stale")}</span> :
            formatDay(ioc.updated, lang)}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        <div className="muted small">{t("db.listsHint")}</div>
        {ioc && (
          <div className="small muted">{ioc.updated ? t("db.listsDate", { date: formatDate(ioc.updated, lang) }) : t("db.listsNone")}</div>
        )}
        {ioc && ioc.sources.length > 0 && (
          <div className="kv small">
            {ioc.sources.map((s) => (
              <Source key={s.name} name={s.name} text={s.error ? t("db.listsKept", { error: te(s.error), n: num(s.count) }) : num(s.count)} bad={!!s.error} />
            ))}
          </div>
        )}
        {ioc?.problems.map((p) => (
          <div key={p} className="small">
            {t(p === "key" ? "db.listsKey" : "db.listsWait")}
          </div>
        ))}
        {noKey && (
          <div className="muted small">
            {t("db.listsNoKey")} <LinkButton onClick={() => nav({ page: "settings", section: "online" })}>{t("db.listsAddKey")}</LinkButton>
          </div>
        )}
        <div className="row">
          <button className={`btn ${ioc && !ioc.updated ? "primary" : ""}`} onClick={() => updateDb("")} disabled={busy}>
            <RefreshCw size={14} className={busy ? "spin" : ""} />
            {busy ? t("db.updating") : t("db.listsUpdate")}
          </button>
        </div>
        {busy && !updating && <LogLine text={updateLog[updateLog.length - 1]} />}
      </div>
    </details>
  );
}

function Source({ name, text, bad }: { name: string; text: string; bad: boolean }) {
  return (
    <>
      <span className="k">{name}</span>
      <span style={bad ? { color: "var(--warn)" } : undefined}>{text}</span>
    </>
  );
}

/** Правила Sigma (SigmaHQ Core) для проверки журналов событий. */
export function SigmaCard() {
  const { t, lang, num } = useI18n();
  const { sigma, updateSigma: update } = useStore();
  const { status: st, busy, line, error: err, done } = sigma;
  const note = done && t(done === "fresh" ? "db.sigmaFresh" : "db.sigmaUpdated");
  return (
    <details className="rule-row">
      <summary>
        <ScrollText size={17} aria-hidden />
        <span>{t("db.sigma")}</span>
        <span className="rule-meta">
          {err ? <span className="error-text">{t(st?.tag ? "db.listsFailed" : "overview.failed")}</span> :
            busy ? t("db.updating") : !st ? t("db.loading") :
            st.tag ? <>{num(st.files)} {t("db.rules")} · {formatDay(st.downloaded, lang)}</> :
            <span className="needs-update">{t("db.sigmaNone")}</span>}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        {st?.tag && <span className="pill tag">{st.package} · {st.tag}</span>}
        <div className="muted small">{t("db.sigmaHint")}</div>
        {st && (
          <div className="small" style={{ color: st.tag ? "var(--muted)" : "var(--warn)" }}>
            {st.tag ? t("db.sigmaFiles", { n: num(st.files), date: formatDay(st.downloaded, lang) }) : t("db.sigmaNone")}
          </div>
        )}
        <ErrorLine text={err} />
        <div className="row">
          <button className={`btn ${st && !st.tag ? "primary" : ""}`} onClick={update} disabled={busy}>
            <RefreshCw size={14} className={busy ? "spin" : ""} />
            {busy ? t("db.updating") : t("db.sigmaUpdate")}
          </button>
          {!busy && note && <span className="muted small">{note}</span>}
        </div>
        {busy && <LogLine text={line} />}
      </div>
    </details>
  );
}

/** ClamAV: дата базы и обновление. Включение и путь — в настройках. */
export function ClamCard() {
  const { t, lang } = useI18n();
  const nav = useNav();
  const { settings, clamDb } = useStore();
  const { busy, error: err, info, loaded } = clamDb;
  const on = settings?.clamav.enabled;
  const ver = info && !info.refused ? parseClamVersion(info.version) : null;
  const noDb = !!info?.bundled && !info.has_db;
  const age = ver?.date ? Math.floor((Date.now() - ver.date.getTime()) / 86400000) : null;
  const stale = age != null && age >= CLAM_STALE_DAYS;
  const day = ver?.date && formatDay(ver.date.toISOString(), lang);
  const warn = (text: string) => <span className="needs-update">{text}</span>;
  return (
    <details className="rule-row">
      <summary>
        <Bug size={17} aria-hidden />
        <span>{t("settings.clamav")}</span>
        <span className="rule-meta">
          {!settings ? t("db.loading") :
            !on ? t("db.clamOff") :
            busy ? t("db.updating") :
            err ? <span className="error-text">{t(info?.has_db ? "db.listsFailed" : "overview.failed")}</span> :
            !loaded ? t("db.loading") :
            !info ? warn(t("db.clamMissing")) :
            info.refused ? warn(t("db.clamRefused")) :
            noDb ? warn(t("db.clamNoDb")) :
            stale ? warn(t("overview.stale")) :
            day ?? ver?.engine}
        </span>
        <ChevronDown size={16} aria-hidden />
      </summary>
      <div className="rule-body stack">
        <div className="muted small">{t("db.clamHint")}</div>
        {on && ver && (
          <div className="small muted">
            {t(info?.bundled ? "settings.clamBuiltIn" : "settings.clamFound", { version: ver.engine })}
            {!noDb && ver.db && <> · {t("settings.clamDb", { db: ver.db, date: day ?? "—" })}</>}
          </div>
        )}
        {on && info?.refused && <div className="small">{t("settings.clamRefused")}</div>}
        {on && stale && !noDb && (
          <div className="small needs-update">
            {t(info?.bundled ? "settings.clamDbOldBuiltIn" : "settings.clamDbOld", { n: age, days: plural(age, "day", lang) })}
          </div>
        )}
        {on && info?.bundled && !info.refused && <ClamDbUpdate hasDb={info.has_db} />}
        <div className="small">
          <LinkButton onClick={() => nav({ page: "settings", section: "clamav" })}>{t("db.clamSettings")}</LinkButton>
        </div>
      </div>
    </details>
  );
}

function RecentCheck({ title, Icon, report }: { title: string; Icon: typeof Activity; report?: ReportEntry }) {
  const { t, lang } = useI18n();
  const nav = useNav();
  return (
    <button
      className="recent-check"
      disabled={!report}
      onClick={() => report && nav({ page: "reports", reportId: report.id })}
      title={report && t("overview.openReport")}
    >
      <Icon size={18} aria-hidden />
      <span className="check-label">
        {title}
        <span className="muted small">{report ? formatDate(report.started, lang) : t("overview.never")}</span>
      </span>
      {report && (
        <>
          <Handled r={report} />
          {report.incomplete && <span className="pill WARN">{t(report.cancelled ? "overview.cancelled" : "overview.partly")}</span>}
          <Counts c={openCounts(report)} />
          <ChevronRight size={16} aria-hidden />
        </>
      )}
    </button>
  );
}

export function Overview() {
  const { t, lang, num } = useI18n();
  const nav = useNav();
  const { reports, quarantineCount, triage, scan, runTriage, db } = useStore();
  const system = reports?.find((r) => r.kind === "triage");
  const files = reports?.find((r) => r.kind === "file_scan");
  const latest = [system, files];
  // Доверенное и файлы в карантине не считаются; неполная проверка — не «чисто»
  const alert = latest.some((r) => r && openCounts(r).ALERT > 0);
  const review = latest.some((r) => r && openCounts(r).WARN > 0);
  const partly = latest.some((r) => r?.incomplete);
  const state = alert ? "alert" : review ? "warn" : partly ? "partly" : system || files ? "clean" : "ready";
  const [heading, description] = ({
    alert: ["overview.statusAttention", "overview.statusAttentionText"],
    warn: ["overview.warning", "overview.warningText"],
    partly: ["overview.statusPartly", "overview.statusPartlyText"],
    clean: ["overview.statusOk", "overview.statusOkText"],
    ready: ["overview.statusUnknown", "overview.statusUnknownText"],
  } as const)[state];
  return (
    <div className="overview">
      <div className="page-head row between">
        <h1>{t("overview.title")}</h1>
        <button className="link vault" onClick={() => nav("quarantine")}>
          <ShieldAlert size={16} aria-hidden />
          {t("overview.quarantine")} · {num(quarantineCount)} {filesWord(quarantineCount, lang)}
          <ChevronRight size={14} aria-hidden />
        </button>
      </div>
      <section className="card status-panel">
        <div className="big-result">
          <div className={`icon status-icon ${state === "alert" ? "bad" : state === "partly" ? "warn" : state}`} aria-hidden>
            {state === "alert" ? <ShieldX size={28} /> : state === "warn" || state === "partly" ? <TriangleAlert size={28} /> :
              state === "clean" ? <ShieldCheck size={28} /> : <Activity size={26} />}
          </div>
          <div className="status-copy">
            <h2 aria-live="polite">{reports ? t(heading) : t("overview.loading")}</h2>
            <p>{reports ? t(description) : t("overview.statusUnknownText")}</p>
            {db?.stale && !db.builtin_only && <p className="needs-update">{t("overview.statusDb")}</p>}
            <MissingData note />
          </div>
        </div>
        <div className="row status-actions">
          <button
            className="btn primary"
            onClick={() => {
              if (!triage.running) runTriage(false);
              nav("triage");
            }}
          >
            {triage.running ? <Loader2 size={16} className="spin" /> : <Activity size={17} aria-hidden />}
            {triage.running ? t("triage.running") : t("overview.system")}
          </button>
          <button className="btn" onClick={() => nav("scan")}>
            {scan.running ? <Loader2 size={16} className="spin" /> : <FileSearch size={16} aria-hidden />}
            {scan.running ? t("triage.running") : t("overview.files")}
          </button>
        </div>
      </section>
      <div className="section-head">
        <h2>{t("overview.history")}</h2>
        <button className="link" onClick={() => nav("reports")}>
          {t("nav.reports")} <ArrowRight size={15} aria-hidden />
        </button>
      </div>
      <div className="overview-list">
        {reports ? (
          <>
            <RecentCheck Icon={Activity} title={t("overview.triage.title")} report={system} />
            <RecentCheck Icon={FileSearch} title={t("overview.scan.title")} report={files} />
          </>
        ) : <div className="muted loading">{t("overview.loading")}</div>}
      </div>
      <div className="section-head"><h2>{t("overview.rules")}</h2></div>
      <div className="overview-list">
        <DbCard />
        <ListsCard />
        <SigmaCard />
        <ClamCard />
      </div>
    </div>
  );
}
