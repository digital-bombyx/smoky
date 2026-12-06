import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import logo from "../assets/logo.png";
import { useI18n, type Lang } from "../i18n";
import { useStore } from "../store";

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
