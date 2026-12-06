import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { I18nProvider } from "./i18n";
import { StoreProvider } from "./store";
import "@fontsource-variable/onest";
import "@fontsource-variable/literata";
import "@fontsource-variable/martian-mono";
import "./styles.css";

// Контекстное меню браузера в приложении ни к чему
document.addEventListener("contextmenu", (e) => {
  if (!(e.target instanceof HTMLElement && e.target.closest("pre, .path, input"))) e.preventDefault();
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <StoreProvider>
        <App />
      </StoreProvider>
    </I18nProvider>
  </StrictMode>,
);
