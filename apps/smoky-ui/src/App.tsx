import { useState } from "react";
import { Activity, FileSearch, FileText, Info, LayoutDashboard, Loader2, ShieldAlert, ShieldCheck } from "lucide-react";
import logo from "./assets/logo.png";
import { api, errorText } from "./api";
import { TitleBar } from "./components";
import { useI18n } from "./i18n";
import { useStore } from "./store";
import { About } from "./pages/About";
import { Overview } from "./pages/Overview";
import { Quarantine } from "./pages/Quarantine";
import { Reports } from "./pages/Reports";
import { Scan } from "./pages/Scan";
import { Triage } from "./pages/Triage";

export type Page = "overview" | "triage" | "scan" | "quarantine" | "reports" | "about";

export function App() {
  const { t } = useI18n();
  const { info, triage, scan, quarantineCount } = useStore();
  const [page, setPage] = useState<Page>("overview");
  const [adminErr, setAdminErr] = useState<string | null>(null);

  const nav: { id: Page; icon: typeof Activity; busy?: boolean; badge?: number }[] = [
    { id: "overview", icon: LayoutDashboard },
    { id: "triage", icon: Activity, busy: triage.running },
    { id: "scan", icon: FileSearch, busy: scan.running },
    { id: "quarantine", icon: ShieldAlert, badge: quarantineCount },
    { id: "reports", icon: FileText },
    { id: "about", icon: Info },
  ];

  const restart = () => api.restartAsAdmin().catch((e) => setAdminErr(errorText(e)));

  return (
    <div className="app">
      <TitleBar />
      <div className="body">
        <aside className="sidebar">
          <div className="brand">
            <img src={logo} alt="" />
            <div>
              <div className="name">smoky</div>
              <div className="ver">v{info?.version}</div>
            </div>
          </div>
          {nav.map(({ id, icon: Icon, busy, badge }) => (
            <button key={id} className={`nav ${page === id ? "active" : ""}`} onClick={() => setPage(id)}>
              <Icon size={17} />
              {t(`nav.${id}`)}
              {busy && <Loader2 size={14} className="spin badge" />}
              {!busy && badge ? <span className="pill ALERT badge">{badge}</span> : null}
            </button>
          ))}
          <div className="spacer" />
          {info && (
            <div className="who">
              {info.is_admin ? (
                <>
                  <ShieldCheck size={14} style={{ color: "var(--clean)" }} /> {t("admin.yes")}
                </>
              ) : (
                <>{info.user}</>
              )}
            </div>
          )}
        </aside>
        <main className="main">
          {info && !info.is_admin && (page === "triage" || page === "overview") && (
            <div className="banner">
              <ShieldAlert size={18} />
              <span className="grow">{adminErr ?? t("admin.no")}</span>
              <button className="btn sm" onClick={restart}>
                {t("admin.restart")}
              </button>
            </div>
          )}
          {page === "overview" && <Overview go={setPage} />}
          {page === "triage" && <Triage />}
          {page === "scan" && <Scan />}
          {page === "quarantine" && <Quarantine />}
          {page === "reports" && <Reports />}
          {page === "about" && <About />}
        </main>
      </div>
    </div>
  );
}
