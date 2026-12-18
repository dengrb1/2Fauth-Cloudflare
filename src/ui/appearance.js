// Run before CSS paints; only the two preferences, never account data, live here.
export const APPEARANCE_SCRIPT = String.raw`
(() => {
  const root = document.documentElement;
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  const choices = { skin: ["glass", "pixel"], mode: ["system", "light", "dark"] };
  const key = "ui_appearance";
  let prefs = {};

  function apply(input) {
    for (const [name, values] of Object.entries(choices)) {
      prefs[name] = values.includes(input?.[name]) ? input[name] : values[0];
    }
    const dark = prefs.mode === "system" ? system.matches : prefs.mode === "dark";
    root.dataset.skin = prefs.skin;
    root.dataset.tone = dark ? "dark" : "light";
    document.querySelector('meta[name="theme-color"]').content = prefs.skin === "pixel"
      ? (dark ? "#141b2b" : "#f6efd6") : (dark ? "#101419" : "#eff3f6");
    document.querySelectorAll("select[data-appearance]").forEach((control) => {
      control.value = prefs[control.dataset.appearance];
    });
  }

  function restore() {
    try { apply(JSON.parse(localStorage.getItem(key))); }
    catch { apply(null); }
  }

  restore();
  document.addEventListener("DOMContentLoaded", () => apply(prefs), { once: true });
  document.addEventListener("change", ({ target }) => {
    if (!target.matches("select[data-appearance]")) return;
    apply({ ...prefs, [target.dataset.appearance]: target.value });
    try { localStorage.setItem(key, JSON.stringify(prefs)); }
    catch { /* Keep the current tab usable without storage. */ }
  });
  system.addEventListener("change", () => apply(prefs));
  window.addEventListener("storage", (event) => {
    if (event.key === key || event.key === null) restore();
  });
})();
`;
