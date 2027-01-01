export type Theme = "dark" | "light";
const KEY = "orisoc-theme";

/** Sky blue and white is the default. A theme that somebody chose before stays chosen. */
export function savedTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light"; // storage can be turned off
  }
}

/** Shows a theme and does not write it down: only a choice is remembered. */
export function showTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

export function chooseTheme(theme: Theme): void {
  showTheme(theme);
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // The choice lasts until the page is closed.
  }
}
