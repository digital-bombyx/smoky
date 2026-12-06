// Навигация между страницами: любая страница может открыть другую, в том
// числе нужный раздел настроек или конкретный отчёт.
import { createContext, useContext } from "react";

export type Page = "overview" | "triage" | "scan" | "quarantine" | "reports" | "settings" | "about";

export interface NavTarget {
  page: Page;
  /** Раздел страницы настроек: id элемента, к которому прокрутить. */
  section?: string;
  /** Отчёт, который открыть на странице «Отчёты». */
  reportId?: string;
}

export const NavCtx = createContext<(to: Page | NavTarget) => void>(() => {});

export function useNav() {
  return useContext(NavCtx);
}
