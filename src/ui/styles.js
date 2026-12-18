export const APP_STYLES = String.raw`
@font-face {
  font-family: Silkscreen;
  src: url("/fonts/silkscreen-5.3.1.woff2") format("woff2");
  font-display: swap;
}
:root {
  color-scheme: light;
  --bg: #eff3f6; --surface: #fff; --surface-subtle: #f5f7f9; --surface-strong: #e8edf1;
  --text: #171c22; --text-muted: #52606c; --line: #dfe5e9; --line-strong: #c6d0d9;
  --brand: #0064cf; --brand-strong: #0052ae; --brand-soft: #e3f0ff; --on-brand: white;
  --danger: #b5211b; --danger-soft: #fff0ee; --warning: #a45108; --focus: var(--brand);
  --glass: rgb(252 254 255 / .52); --glint: rgb(255 255 255 / .95); --edge: rgb(57 76 99 / .14);
  --reflection: rgb(255 255 255 / .54); --ice: #7abdefa6; --apricot: #ffbf8e87;
  --radius-sm: 12px; --radius-md: 20px; --radius-lg: 30px;
  --shadow-sm: 0 2px 5px rgb(37 53 67 / .035);
  --shadow-md: 0 12px 34px rgb(21 33 50 / .10), 0 2px 5px rgb(21 33 50 / .06);
  --sidebar-width: 236px;
  --topbar-height: 68px;
}
:root[data-tone="dark"] {
  color-scheme: dark;
  --bg: #101419; --surface: #20252b; --surface-subtle: #272e36; --surface-strong: #343e48;
  --text: #f5f7fa; --text-muted: #b8c4ce; --line: #353f49; --line-strong: #54606d;
  --brand: #84c1ff; --brand-strong: #a6d4ff; --brand-soft: #233c56; --on-brand: #081f37;
  --glass: rgb(29 34 42 / .66); --glint: rgb(255 255 255 / .32); --edge: rgb(0 0 0 / .45);
  --reflection: rgb(255 255 255 / .09); --ice: #286aab91; --apricot: #93471e6e;
  --danger: #ff9991; --danger-soft: #482729; --warning: #ffbe79;
  --shadow-md: 0 10px 34px rgb(0 0 0 / .26);
}
* { box-sizing: border-box; }
html { min-width: 320px; background: var(--bg); }
body {
  margin: 0;
  min-height: 100vh;
  min-height: 100dvh;
  color: var(--text);
  background:
    radial-gradient(ellipse 54% 80% at 0 0, var(--ice), transparent),
    radial-gradient(ellipse 48% 70% at 92% 100%, var(--apricot), transparent), var(--bg);
  background-attachment: fixed;
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, system-ui, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
button, input, select, textarea { font: inherit; }
button, input, select, textarea, summary { outline: none; }
button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible,
summary:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
button { cursor: pointer; }
button, summary { touch-action: manipulation; }
button:disabled { cursor: not-allowed; opacity: .52; }
.hidden, [hidden] { display: none !important; }
.visible { display: block !important; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }
.muted { color: var(--text-muted); font-size: 13px; }
.error { color: var(--danger); font-size: 13px; }
.stack { display: grid; gap: 16px; }
.row { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.spacer { flex: 1; }

.auth-shell {
  min-height: 100vh;
  min-height: 100dvh;
  display: grid;
  place-items: center;
  padding: 32px 18px;
  position: relative; isolation: isolate; overflow: hidden;
}
[data-skin="glass"] .auth-shell {
  background:
    radial-gradient(ellipse 56% 52% at 27% 76%, var(--ice), transparent),
    radial-gradient(ellipse 58% 44% at 78% 21%, var(--apricot), transparent);
}
.auth-card {
  width: min(100%, 442px); min-width: 0; padding: 32px;
  border-radius: 36px;
}
#loginForm { margin-top: 28px; }
.auth-form .btn { min-height: 48px; }
.auth-form [role="status"]:empty { display: none; }
.auth-footer { gap: 6px; flex-wrap: wrap; }
.auth-footer select { flex: 1 1 auto; width: auto; padding: 6px; font-size: 13px; background: transparent; border-color: transparent; }
.auth-footer select:hover { background: var(--surface); }
.auth-footer option { color: var(--text); background: var(--surface); }
.brand { display: flex; align-items: center; gap: 9px; }
.brand-mark { display: grid; place-items: center; color: var(--brand); }
.brand-mark svg { width: 32px; height: 32px; }
.brand-copy strong { display: block; font-size: 23px; letter-spacing: -.05em; }
.auth-card .brand { justify-content: center; }
.auth-card .brand-copy strong { font-size: 29px; }
.auth-card .brand-mark svg { width: 38px; height: 38px; }
.auth-heading { margin: 30px 0 22px; }
.auth-heading h1, .auth-heading h2 { margin: 0 0 6px; font-size: 27px; letter-spacing: -.035em; }
.auth-heading p { margin: 0; color: var(--text-muted); }
.auth-form { display: grid; gap: 16px; }
.auth-footer { display: flex; align-items: center; justify-content: space-between; margin-top: 24px; padding-top: 18px; border-top: 1px solid var(--line); }

.field { display: grid; gap: 7px; min-width: 0; }
.field > span, .field-label { color: var(--text); font-weight: 600; font-size: 13px; }
.field-hint { color: var(--text-muted); font-size: 12px; font-weight: 400; }
input, select, textarea {
  width: 100%; min-height: 44px; padding: 10px 12px;
  color: var(--text); background: var(--surface);
  border: 1px solid var(--line-strong); border-radius: var(--radius-sm);
  transition: border-color .15s ease, box-shadow .15s ease;
}
input:hover, select:hover, textarea:hover { border-color: var(--text-muted); }
input:focus, select:focus, textarea:focus { border-color: var(--focus); box-shadow: 0 0 0 3px var(--brand-soft); }
textarea { resize: vertical; min-height: 126px; }
input[type="color"] { padding: 5px; min-width: 48px; }
input[type="file"] { padding: 8px; }

.btn {
  min-height: 44px; display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 9px 15px; border: 1px solid transparent; border-radius: 10px;
  color: var(--on-brand); background: var(--brand); font-weight: 650;
  transition: transform .15s ease;
}
.btn:hover:not(:disabled) { background: var(--brand-strong); }
.btn[aria-busy="true"]::after { content: ""; width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .65s linear infinite; }
.btn:active:not(:disabled) { transform: translateY(1px); }
.btn svg { width: 17px; height: 17px; }
.btn-secondary { color: var(--text); background: var(--surface); border-color: var(--line-strong); }
.btn-secondary:hover:not(:disabled) { background: var(--surface-subtle); border-color: var(--text-muted); }
.btn-quiet { color: var(--text-muted); background: transparent; border-color: transparent; }
.btn-quiet:hover:not(:disabled) { color: var(--text); background: var(--surface-strong); }
.btn-danger { color: white; background: #b5211b; }
.btn-danger:hover:not(:disabled) { background: #8f1b13; }
.btn-block { width: 100%; }
.icon-btn { width: 44px; height: 44px; padding: 0; border-radius: 10px; }

.app-shell { display: flow-root; min-height: 100vh; padding-left: var(--sidebar-width); }
.sidebar {
  position: fixed; inset: 0 auto 0 0; z-index: 40; width: var(--sidebar-width);
  display: flex; flex-direction: column; padding: 26px 18px;
  overflow-y: auto;
  border-radius: var(--radius-lg);
}
.sidebar .brand { padding: 0 10px 30px; }
.nav { display: grid; gap: 4px; }
.nav-item {
  width: 100%; min-height: 48px; display: flex; align-items: center; gap: 12px;
  padding: 10px 14px; color: var(--text); background: transparent;
  border: 0; border-radius: 24px; text-align: left; font-size: 15px; font-weight: 500;
  transition: transform .18s;
}
.nav-item svg { width: 20px; height: 20px; }
.nav-item:hover { background: var(--reflection); }
.nav-item.active { color: var(--brand); background: var(--surface); font-weight: 650; box-shadow: var(--shadow-sm); }
.nav-item:active { transform: scale(.97); }
.sidebar-bottom { margin-top: auto; padding-top: 14px; border-top: 1px solid var(--edge); }
.sidebar-user { display: flex; align-items: center; gap: 10px; padding: 8px; }
.avatar { width: 36px; height: 36px; display: grid; place-items: center; border-radius: 50%; color: var(--brand); background: var(--brand-soft); font-weight: 800; }
.sidebar-user-copy { min-width: 0; }
.sidebar-user-copy strong { display: block; overflow: hidden; text-overflow: ellipsis; }
.sidebar-user-copy span { color: var(--text-muted); font-size: 12px; }
.sidebar .btn-quiet { width: 100%; justify-content: flex-start; color: var(--text-muted); }
.sidebar .btn-quiet:hover { color: var(--text); background: var(--surface); }

.topbar {
  position: sticky; top: 14px; z-index: 30; min-height: var(--topbar-height);
  display: flex; align-items: center; gap: 14px; padding: 10px 12px 10px 24px;
  margin: 16px 28px 0; border-radius: 36px;
}
.topbar .btn, .auth-form .btn { border-radius: 24px; }
.topbar .btn-primary { box-shadow: inset 0 1px 2px var(--reflection), 0 3px 9px var(--edge); }
:where(.topbar, .auth-card, .sidebar) {
  border: 1px solid var(--glint);
  background: var(--surface);
  box-shadow: var(--shadow-md);
}
@media (min-width: 901px) {
  .sidebar { inset: 16px auto 16px 16px; width: calc(var(--sidebar-width) - 16px); padding-inline: 12px; }
  .settings-grid .passkeys { grid-area: 1 / 2 / 3 / 3; }
  .settings-grid { align-items: start; }
}
#passkeyList { display: grid; gap: 10px; }
#passkeyList .row { border-top: 1px solid var(--line); padding-top: 10px; }
.panel p { margin: 0; }
#entryCount { margin-inline-start: auto; align-self: center; }
.entry-initial {
  display: grid; place-items: center; flex: 0 0 42px; height: 42px; font-size: 17px; font-weight: 700;
  background: var(--surface-subtle); color: var(--text); border-radius: 13px;
}
.mobile-menu { display: none; }
.page-title { flex: 1; min-width: 140px; }
.page-title h1 { margin: 0; font-size: 21px; letter-spacing: -.025em; }
.topbar-search { position: relative; flex: 0 1 350px; min-width: 0; }
.topbar-search svg { position: absolute; left: 12px; top: 12px; width: 18px; color: var(--text-muted); }
.topbar-search input { padding-left: 39px; border-radius: 999px; background: var(--surface); border-color: var(--edge); }
.main { width: min(100%, 1920px); margin: 0 auto; padding: 24px 28px; }
.workspace { display: none; }
.workspace.active { display: block; }
.section-gap { margin-top: 18px; }
.admin-actions { justify-content: flex-end; margin-bottom: 18px; }
#passkeyLogin { background: var(--brand-soft); color: var(--text); border-color: var(--line); }
#passkeyLogin:hover { border-color: var(--focus); }
#passkeyLogin svg { width: 21px; height: 21px; }
#passkeyLogin span { white-space: normal; }

.panel { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-md); box-shadow: var(--shadow-sm); }
.panel-head { display: flex; align-items: center; justify-content: space-between; gap: 14px; padding: 18px 20px; border-bottom: 1px solid var(--line); }
.panel-head h3 { margin: 0; font-size: 16px; }
.panel-body { padding: 20px; }
.toolbar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; }
.toolbar .field-inline { width: auto; min-width: 170px; flex: 0 1 176px; }
.toolbar select { min-height: 44px; }
.entries-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 294px), 1fr)); gap: 18px; }
.entry-card {
  position: relative; min-width: 0; padding: 18px;
  border: 1px solid var(--line); border-radius: var(--radius-md); background: var(--surface);
  box-shadow: var(--shadow-sm); transition: transform .16s ease, box-shadow .16s ease, border-color .16s ease;
}
.entry-card:hover { border-color: var(--line-strong); }
.entry-card.disabled { opacity: .63; }
.entry-card.dragging { z-index: 2; opacity: .72; transform: scale(.985); border-color: var(--brand); box-shadow: var(--shadow-md); }
.entry-card.drag-target { border-color: var(--brand); }
.entry-card-head { display: flex; align-items: center; gap: 6px; }
.entry-ident { margin-left: 3px; }
.entry-menu-wrap { margin-inline: -6px; }
.entry-ident { min-width: 0; flex: 1; }
.entry-ident h3 { margin: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 16px; }
.entry-ident p { margin: 2px 0 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-muted); font-size: 12px; }
.entry-menu-wrap { position: relative; }
.drag-handle {
  width: 44px; height: 44px; flex: 0 0 44px; display: grid; place-items: center;
  padding: 0; border: 0; border-radius: 8px; color: var(--text-muted); background: transparent;
  font-size: 22px; line-height: 1; cursor: grab; touch-action: none; user-select: none;
}
.drag-handle:hover { color: var(--text); background: var(--surface-strong); }
.drag-handle:active { cursor: grabbing; }
.entry-menu {
  position: absolute; top: 44px; right: 0; z-index: 15; width: 205px; padding: 7px;
  border: 1px solid var(--line); border-radius: 11px; background: var(--surface); box-shadow: var(--shadow-md);
}
.entry-menu button, .entry-menu label { width: 100%; min-height: 44px; display: flex; align-items: center; gap: 9px; padding: 8px 10px; border: 0; border-radius: 8px; color: var(--text); background: transparent; text-align: left; }
.entry-menu button:hover { background: var(--surface-strong); }
.entry-menu button.danger { color: var(--danger); }
.entry-menu select { min-height: 44px; margin: 5px 0; }
.badges:empty { display: none; }
.badges { min-height: 20px; display: flex; align-items: center; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.badge { display: inline-flex; align-items: center; gap: 5px; color: var(--text-muted); font-size: 12px; overflow-wrap: anywhere; }
.badge + .badge { padding-inline-start: 8px; border-left: 1px solid var(--line); }
.swatch { width: 8px; height: 8px; flex: 0 0 auto; border-radius: 50%; background: var(--brand); }
.code-button {
  width: 100%; min-height: 54px; display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
  justify-content: space-between; margin: 6px 0; padding: 0; border: 0;
  color: var(--text); background: transparent; text-align: left;
}
.code { font: 600 clamp(28px, 2.45vw, 34px)/1.25 ui-monospace, Consolas, monospace; letter-spacing: .065em; font-variant-numeric: tabular-nums; }
.code-action { color: var(--brand); background: var(--brand-soft); border-radius: 20px; padding: 7px 12px; font-size: 13px; font-weight: 600; }
.code-button:hover .code-action { background: var(--brand); color: var(--on-brand); }
.code-button:active .code-action { transform: scale(.95); }
.code-caption { display: flex; gap: 12px; align-items: center; color: var(--text-muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.progress { flex: 1; height: 4px; overflow: hidden; border-radius: 999px; background: var(--surface-strong); }
.progress > i { display: block; height: 100%; width: 0; border-radius: inherit; background: var(--brand); transition: width .25s linear; }
.expiring { color: var(--warning); }
.expiring i { background: currentColor; }

.empty-state { grid-column: 1 / -1; display: grid; justify-items: center; gap: 10px; padding: 64px 22px; border: 1px dashed var(--line-strong); border-radius: var(--radius-md); color: var(--text-muted); text-align: center; background: var(--surface); }
.empty-state svg { width: 44px; height: 44px; color: var(--brand); }
.empty-state h3 { margin: 4px 0 0; color: var(--text); }
.empty-state p { margin: 0; max-width: 390px; }
.skeleton { min-height: 230px; overflow: hidden; background: var(--surface); }
.skeleton::after { content: ""; display: block; width: 75%; height: 14px; margin: 22px; border-radius: 8px; background: var(--surface-strong); box-shadow: 0 38px var(--surface-strong), 0 89px var(--surface-strong); }

.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(320px, 100%), 1fr)); gap: 18px; align-items: start; }
.group-list { display: grid; gap: 10px; }
.group-item { display: flex; align-items: center; gap: 12px; padding: 14px; border: 1px solid var(--line); border-radius: 11px; }
.group-color { width: 34px; height: 34px; border-radius: 10px; background: var(--brand); }
.group-copy { min-width: 0; flex: 1; }
.group-copy strong { display: block; }
.group-copy span { color: var(--text-muted); font-size: 12px; }
.callout { padding: 14px 16px; border-radius: 11px; color: var(--text); background: var(--brand-soft); }
.callout strong { display: block; margin-bottom: 2px; }
.transfer-grid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 18px; }
.action-card { padding: 20px; }
.action-card h3 { margin: 0 0 5px; }
.action-card p { min-height: 42px; margin: 0 0 16px; color: var(--text-muted); }
.recommended { border-color: var(--line); box-shadow: inset 0 3px 0 var(--brand); }
.settings-grid { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 18px; }
.setting-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(128px, 44%); align-items: center; gap: 20px; padding: 18px 0; border-bottom: 1px solid var(--line); }
.setting-row:last-child { border-bottom: 0; }
.setting-row h3 { margin: 0 0 3px; font-size: 14px; }
.setting-row p { margin: 0; color: var(--text-muted); font-size: 12px; }

.table-wrap { width: 100%; overflow-x: auto; overscroll-behavior-inline: contain; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 13px 12px; border-bottom: 1px solid var(--line); text-align: left; white-space: nowrap; }
th { color: var(--text-muted); background: var(--surface-subtle); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
td.actions { display: flex; flex-wrap: wrap; gap: 7px; }

.dialog { width: min(calc(100% - 40px), 680px); max-height: min(88vh, 860px); padding: 0; overflow: hidden; border: 1px solid var(--line); border-radius: 16px; color: var(--text); background: var(--surface); box-shadow: 0 28px 80px rgba(9,34,36,.24); }
.dialog.wide { width: min(calc(100% - 40px), 860px); }
.dialog::backdrop { background: rgba(7,29,31,.48); backdrop-filter: blur(3px); }
.dialog-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; padding: 24px 28px 19px; border-bottom: 1px solid var(--line); }
.dialog-head h2 { margin: 0; font-size: 21px; }
.dialog-head p { margin: 4px 0 0; color: var(--text-muted); font-size: 13px; }
.dialog-body { max-height: calc(88vh - 158px); overflow-y: auto; padding: 24px 28px; }
#actionError:not(:empty) { padding: 0 24px 12px; }
.dialog-footer { display: flex; justify-content: flex-end; gap: 10px; padding: 17px 28px; border-top: 1px solid var(--line); background: var(--surface-subtle); }
.form-grid { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 15px; }
.span-2 { grid-column: 1 / -1; }
.advanced { border: 1px solid var(--line); border-radius: 11px; }
.advanced summary { cursor: pointer; padding: 12px 14px; font-weight: 650; }
.advanced .advanced-body { padding: 2px 14px 14px; }
.scan-preview { width: 100%; max-height: 300px; border-radius: 11px; background: #102d30; }

.toast-region { position: fixed; right: 20px; bottom: 20px; z-index: 100; display: grid; gap: 10px; width: min(360px, calc(100% - 40px)); }
.toast { display: flex; align-items: flex-start; gap: 10px; padding: 13px 15px; border: 1px solid var(--line); border-radius: 16px; color: var(--text); background: var(--surface); box-shadow: var(--shadow-md); animation: toast-in .18s ease-out; }
.toast.error { color: var(--danger); border-color: var(--danger); background: var(--danger-soft); }
.toast strong { display: block; }
.toast button { margin-left: auto; padding: 0; border: 0; color: inherit; background: transparent; }
.sidebar-scrim { display: none; }

.appearance-row { grid-template-columns: 1fr 1fr; gap: 8px; }
.appearance-row h3 { grid-column: 1 / -1; }
.appearance-row select { min-width: 0; padding-inline: 6px; }
.setting-row:first-child { padding-top: 0; }
html { scroll-padding-top: 110px; }
@keyframes toast-in { from { opacity: 0; transform: translateY(8px); } }
@keyframes spin { to { transform: rotate(360deg); } }

@media (max-width: 1024px) {
  :root { --sidebar-width: 238px; }
  .main { padding: 24px; }
  .topbar { margin-inline: 24px; }
}

@media (max-width: 900px) {
  .app-shell { padding-left: 0; }
  body.sidebar-open { overflow: hidden; }
  .sidebar {
    transform: translateX(calc(-100% - 32px)); width: min(86vw, 292px);
    padding-top: max(22px, env(safe-area-inset-top));
    padding-bottom: max(22px, env(safe-area-inset-bottom));
    padding-left: max(16px, env(safe-area-inset-left));
    transition: transform .2s ease; box-shadow: var(--shadow-md);
  }
  body.sidebar-open .sidebar { transform: translateX(0); }
  .sidebar-scrim { position: fixed; inset: 0; z-index: 35; display: block; visibility: hidden; opacity: 0; background: rgba(8,31,33,.46); transition: opacity .2s ease; }
  body.sidebar-open .sidebar-scrim { visibility: visible; opacity: 1; }
  .mobile-menu { display: inline-flex; }
  .topbar {
    top: max(8px, env(safe-area-inset-top)); margin: max(8px, env(safe-area-inset-top)) max(10px, env(safe-area-inset-right)) 0 max(10px, env(safe-area-inset-left));
    min-height: 60px; padding: 8px; flex-wrap: wrap; gap: 8px; border-radius: 30px;
  }
  .sidebar { border-radius: 0 28px 28px 0; }
  .page-title { min-width: 0; flex: 1; text-align: center; }
  .mobile-menu { border-color: transparent; background: transparent; }
  .topbar:not(:has(.btn-primary:not([hidden]))) .page-title { margin-right: 52px; }
  html { scroll-padding-top: 144px; }
  .topbar-search { order: 5; flex: 1 0 100%; max-width: none; }
  .topbar .btn-primary span { display: none; }
  .topbar .btn-primary { width: 44px; padding: 0; }
  .main {
    padding: 18px max(14px, env(safe-area-inset-right)) max(28px, env(safe-area-inset-bottom)) max(14px, env(safe-area-inset-left));
  }
  .setting-row { grid-template-columns: 1fr; gap: 10px; }
  .setting-row select { max-width: 320px; }
  .dialog-footer { position: sticky; bottom: 0; }
}

@media (max-width: 600px) {
  .entries-grid, .transfer-grid, .settings-grid { grid-template-columns: 1fr; }
  .toolbar { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .toolbar .field-inline { width: 100%; min-width: 0; }
  .toolbar #entryCount { grid-column: auto; }
  .toolbar select { min-width: 0; padding-inline: 6px; }
  .action-card .row > .btn,
  .action-card .row > input,
  .dialog .row > .btn { flex: 1 1 100%; width: 100%; }
  .group-item { align-items: flex-start; }
  .group-item > .btn { min-width: 44px; }
  .toast-region {
    right: max(12px, env(safe-area-inset-right));
    bottom: max(12px, env(safe-area-inset-bottom));
    width: auto; left: max(12px, env(safe-area-inset-left));
  }
}

@media (max-width: 480px) {
  .auth-shell { padding: max(16px, env(safe-area-inset-top)) 12px max(16px, env(safe-area-inset-bottom)); }
  .auth-card { padding: 22px 18px; border-radius: 24px; }
  .auth-footer { gap: 2px; }
  .auth-footer select { flex: 1 1 28%; min-width: 0; }
  .auth-footer select:first-child { flex-basis: 36%; }
  .auth-footer select { font-size: 12px; padding-inline: 2px; }
  .entry-card { padding: 15px; }
  .entry-card-head { gap: 6px; }
  .code { font-size: clamp(24px, 9vw, 30px); letter-spacing: clamp(.06em, 1.5vw, .12em); overflow-wrap: anywhere; }
  .form-grid { grid-template-columns: 1fr; }
  .span-2 { grid-column: auto; }
  .dialog { width: 100%; max-width: none; max-height: 94vh; max-height: 94dvh; margin: auto 0 0; border-radius: 18px 18px 0 0; }
  .dialog-body { max-height: calc(94vh - 145px); max-height: calc(94dvh - 145px); padding: 18px 16px; }
  .dialog-head { padding: 18px 16px 14px; }
  .dialog-footer { padding: 14px 16px max(14px, env(safe-area-inset-bottom)); }
  .dialog-footer .btn { flex: 1; }
  .panel-body { padding: 16px; }
  td.actions { min-width: 240px; }
}

/* Refracted rim and reflected light live on the control plane only. */
@supports ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {
  [data-skin="glass"] :is(.topbar, .sidebar, .auth-card, .entry-menu, .dialog) {
    background:
      radial-gradient(ellipse 70% 120% at 8% -16%, var(--reflection), transparent),
      linear-gradient(155deg, transparent 60%, var(--reflection) 135%), var(--glass);
    -webkit-backdrop-filter: blur(26px) saturate(165%);
    backdrop-filter: blur(26px) saturate(165%);
    border: 1px solid var(--glint);
    border-bottom-color: var(--edge);
    box-shadow: inset 0 1px 1px var(--glint), inset 0 -2px 3px var(--reflection),
      inset 1px 0 3px var(--reflection), inset -1px 0 3px var(--glint), var(--shadow-md);
  }
  [data-skin="glass"] :is(.entry-menu, .dialog) {
    background-color: color-mix(in srgb, var(--surface) 85%, transparent);
    border-radius: 22px;
  }
  [data-skin="glass"] :is(.nav-item.active, .topbar-search input, .auth-form input) {
    background: color-mix(in srgb, var(--surface) 72%, transparent);
    box-shadow: inset 0 1px 3px var(--edge), 0 1px 0 var(--reflection);
  }
}
:root[data-skin="pixel"] {
  --bg: #f6efd6; --surface: #fffbee; --surface-subtle: #f8efd6; --surface-strong: #ece0be;
  --text: #26253b; --text-muted: #595267; --line: #b7a47e; --line-strong: #423954;
  --brand: #853d1b; --brand-strong: #6e3012; --brand-soft: #ffe4a6; --on-brand: #fffbee;
  --radius-sm: 0; --radius-md: 0; --radius-lg: 0;
  --edge: #29263b; --shadow-sm: 3px 3px var(--edge); --shadow-md: 5px 5px var(--edge);
  --lcd: #c8e695; --ink: #253d24; --track: #457444;
}
:root[data-skin="pixel"][data-tone="dark"] {
  --bg: #141b2b; --surface: #232d45; --surface-subtle: #1b2337; --surface-strong: #374360;
  --text: #fff5dc; --text-muted: #bfcae1; --line: #526087; --line-strong: #96a7c5;
  --brand: #ffca69; --brand-strong: #ffda91; --brand-soft: #473833; --on-brand: #292034;
  --edge: #070b16; --lcd: #122e2b; --ink: #a1ffbf; --track: #74e5aa;
}
[data-skin="pixel"] body {
  background: radial-gradient(var(--line) .8px, transparent 1px) 0 0 / 12px 12px, var(--bg);
  font-family: ui-monospace, Consolas, monospace;
}
[data-skin="pixel"] :is(button, input, select, .entry-menu, .dialog, .avatar, .badge, .topbar, .sidebar,
  .auth-card, .entry-initial, .group-item, .group-color, .toast, .callout, .progress, .advanced, .code-action) {
  border-radius: 0;
}
[data-skin="pixel"] :is(.topbar, .sidebar, .auth-card, .entry-card, .entry-menu, .dialog, .panel, .btn:not(.btn-quiet)) {
  border: 2px solid var(--line-strong); box-shadow: var(--shadow-sm);
}
[data-skin="pixel"] :is(.brand-copy strong, .code, .entry-initial) {
  font-family: Silkscreen, monospace; font-weight: 400; letter-spacing: 0;
}
[data-skin="pixel"] .entry-initial { background: var(--brand-soft); border: 2px solid var(--line-strong); }
[data-skin="pixel"] .nav-item.active { color: var(--on-brand); background: var(--brand); }
[data-skin="pixel"] .code-button {
  background: var(--lcd); color: var(--ink); border: 2px solid var(--edge);
  padding: 6px 8px; box-shadow: inset 2px 2px rgb(0 0 0 / .16);
}
[data-skin="pixel"] .code-action { background: transparent; color: inherit; padding: 4px; }
[data-skin="pixel"] .code { font-size: clamp(22px, 7vw, 27px); }
@media (max-width: 359px) {
  .auth-footer select:first-child { flex-basis: 100%; }
  .auth-footer select { text-align: center; background: var(--surface-subtle); }
  .auth-footer { gap: 6px; }
}
[data-skin="pixel"] .progress {
  height: 9px; mask-image: repeating-linear-gradient(90deg, black 0 8px, transparent 8px 10px);
}
[data-skin="pixel"] .code-caption:not(.expiring) i { background: var(--track); }
[data-skin="pixel"] .progress i { transition: none; }
[data-skin="pixel"] button:active:not(:disabled) { transform: translate(2px, 2px); box-shadow: none; }
[data-skin="pixel"] .dialog::backdrop { backdrop-filter: none; }
@media (prefers-reduced-transparency: reduce), (prefers-contrast: more), (forced-colors: active) {
  [data-skin="glass"] :is(.topbar, .auth-card, .sidebar, .entry-menu, .dialog, .nav-item.active, .topbar-search input, .auth-form input) {
    background: var(--surface); border-color: var(--line-strong);
    -webkit-backdrop-filter: none; backdrop-filter: none; box-shadow: none;
  }
  .dialog::backdrop { backdrop-filter: none; }
  .nav-item.active { outline: 2px solid currentColor; }
}
@media (forced-colors: active) {
  .progress > i { background: Highlight; forced-color-adjust: none; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; }
}
`;
