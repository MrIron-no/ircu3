// ircu3 admin: boot, sign-in, the shell (top bar, navigation), the pages and the one-second refresh.

import * as api from "./api.js";
import {h, icon, mount, $, duration, clock} from "./dom.js";
import {MeshMap} from "./mesh.js";
import {alerts, tiles, sidePanel, membersTable, linksTable} from "./panels.js";
import {diagnostics} from "./diag.js";
import {lookupPanel} from "./lookup.js";
import {adminsOnly, auditPage, usersPage} from "./pages.js";
import {editPage} from "./editor.js";
import {historyPage} from "./history.js";

const POLL_MS = 1000;
const STALE_MS = 4000;

const NAV = [
  {route: "mesh", label: "Mesh", icon: "mesh"},
  {route: "diagnostics", label: "Diagnostics", icon: "pulse"},
  {section: "Network config"},
  {route: "edit", label: "Edit config", icon: "edit"},
  {route: "history", label: "History", icon: "clock"},
  {section: "Access"},
  {route: "audit", label: "Audit log", icon: "list"},
  {route: "users", label: "Users", icon: "users"},
];

const state = {
  session: null,
  data: null,          // the latest /api/map answer
  mesh: null,          // the latest /api/mesh answer (diagnostics page)
  compare: null,
  selection: null,
  table: "members",
  route: "mesh",
  map: null,           // MeshMap
  layoutLoaded: false,
  timer: 0,
};

// ---- theme ----

function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}

function currentTheme() {
  return document.documentElement.dataset.theme
    || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
}

function renderThemeToggle() {
  const dark = currentTheme() === "dark";
  mount($("#theme-toggle"), icon(dark ? "sun" : "moon"));
}

function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("ircu3-admin-theme", next); } catch (e) { /* private mode */ }
  renderThemeToggle();
}

// ---- boot and sign-in ----

function show(id) {
  for (const el of ["#boot", "#login", "#shell"]) $(el).hidden = el !== id;
}

async function boot() {
  try { applyTheme(localStorage.getItem("ircu3-admin-theme")); } catch (e) { /* private mode */ }
  $("#theme-toggle").addEventListener("click", toggleTheme);
  $("#login-form").addEventListener("submit", submitLogin);
  window.addEventListener("hashchange", route);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
  // Nothing fails silently: an exception or a rejected promise no handler took is shown as an error toast.
  window.addEventListener("error", ev => toast(`Unexpected error: ${ev.message || ev.error || "unknown"}`, "bad"));
  window.addEventListener("unhandledrejection", ev => {
    const r = ev.reason;
    toast(`Unexpected error: ${(r && r.message) || r || "unknown"}`, "bad");
  });
  try {
    const s = await api.session();
    if (s) start(s);
    else show("#login");
  } catch (e) {
    mount($("#boot p"), e.message);
  }
}

async function submitLogin(ev) {
  ev.preventDefault();
  const err = $("#login-error");
  const button = $("#login-submit");
  err.hidden = true;
  button.disabled = true;
  try {
    const s = await api.login($("#login-name").value, $("#login-password").value);
    $("#login-password").value = "";
    start(s);
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    button.disabled = false;
  }
}

async function signOut() {
  try { await api.logout(); } catch (e) { /* the session is gone either way */ }
  location.hash = "";
  location.reload();
}

function start(s) {
  state.session = s;
  show("#shell");
  renderThemeToggle();
  renderUser();
  route();
  tick();
}

function sessionLost() {
  clearTimeout(state.timer);
  state.session = null;
  show("#login");
  const err = $("#login-error");
  err.textContent = "Your session ended. Sign in again.";
  err.hidden = false;
}

// ---- shell ----

function renderUser() {
  const s = state.session;
  const initial = (s.user[0] || "?").toUpperCase();
  mount($("#user-chip"),
    h("div", {class: "avatar", "aria-hidden": "true"}, initial),
    h("div", {class: "user-name"}, h("span", {}, s.user),
      h("small", {}, s.role + (s.read_only ? " · read-only" : ""))),
    s.logins ? h("button", {class: "btn btn-icon btn-ghost", type: "button", title: "Sign out", "aria-label": "Sign out", onclick: signOut}, icon("logout")) : null);
  mount($("#sidebar-foot"),
    h("span", {}, "Hub admin API"),
    h("span", {class: "mono"}, s.hub_url));
}

function renderNav() {
  mount($("#nav"), NAV.map(item => item.section
    ? h("div", {class: "nav-label"}, item.section)
    : h("a", {href: `#/${item.route}`, class: state.route === item.route ? "active" : "", "aria-current": state.route === item.route ? "page" : false},
      icon(item.icon), item.label, item.soon ? h("span", {class: "soon"}, "soon") : null)));
}

function renderTop() {
  const d = state.data;
  const map = d && d.map;
  const net = $("#network-chip");
  if (map) {
    mount(net, icon("mesh", "icon-sm"), h("b", {}, map.network || "no signed config"),
      h("span", {class: "muted"}, `via ${map.hub.name}`));
  } else {
    mount(net, h("span", {class: "muted"}, "waiting for the hub…"));
  }
  const cfg = $("#config-chip");
  cfg.hidden = !(map && map.config);
  if (map && map.config) mount(cfg, `config v${map.config.version} · ${map.config.head.slice(0, 12)}`);
  const live = $("#live");
  if (!d) {
    live.className = "live stale";
    mount(live, h("span", {class: "pulse"}), "connecting");
    return;
  }
  const st = d.status;
  const age = st.updated_ms ? st.now_ms - st.updated_ms : Infinity;
  if (st.hub_error) {
    live.className = "live error";
    mount(live, h("span", {class: "pulse"}), "hub not answering");
    live.title = st.hub_error;
  } else if (age > STALE_MS) {
    live.className = "live stale";
    mount(live, h("span", {class: "pulse"}), `stale · ${duration(age)}`);
  } else {
    live.className = "live";
    mount(live, h("span", {class: "pulse"}), `live · ${clock(st.updated_ms)}`);
    live.title = "";
  }
}

// ---- routing ----

function route() {
  const r = (location.hash.replace(/^#\/?/, "") || "mesh").split("/")[0];
  state.route = NAV.some(n => n.route === r) ? r : "mesh";
  renderNav();
  state.map = null;
  state.layoutLoaded = false;
  renderPage(true);
  $("#page").focus({preventScroll: true});
}

function select(sel) {
  state.selection = sel;
  if (state.map) state.map.select(sel);
  renderPage(false);
}

// ---- map view ----

const MAP_VIEW_KEY = "ircu3-admin-map-view";

/** The map view the user picked last: `normal` or `heat`. */
function savedMapView() {
  try { return localStorage.getItem(MAP_VIEW_KEY) === "heat" ? "heat" : "normal"; } catch (e) { return "normal"; }
}

function setMapView(view, buttons) {
  try { localStorage.setItem(MAP_VIEW_KEY, view); } catch (e) { /* private mode */ }
  for (const [v, b] of Object.entries(buttons)) b.setAttribute("aria-pressed", String(v === view));
  if (state.map) state.map.setMode(view);
}

// ---- pages ----

/** The mesh page; `fresh` builds it, otherwise only the parts around the map are refreshed. */
function meshPage(fresh) {
  const page = $("#page");
  if (fresh || !state.map) {
    const mapWrap = h("div", {class: "map-wrap"});
    const legend = h("div", {class: "legend"},
      ["up", "broken", "asymmetric", "member_down"].map(s => h("span", {},
        svgLegend(s), {up: "up", broken: "broken (both ends up)", asymmetric: "one end only", member_down: "to a down member"}[s])));
    const view = savedMapView();
    const viewButtons = {};
    viewButtons.normal = h("button", {class: "btn", type: "button", "aria-pressed": String(view === "normal"),
      title: "Members coloured by their state", onclick: () => setMapView("normal", viewButtons)}, "Normal");
    viewButtons.heat = h("button", {class: "btn", type: "button", "aria-pressed": String(view === "heat"),
      title: "Members coloured by their user count", onclick: () => setMapView("heat", viewButtons)}, "Users (heat)");
    const tools = h("div", {class: "map-tools"},
      h("div", {class: "btn-group segmented", role: "group", "aria-label": "Map view"}, viewButtons.normal, viewButtons.heat),
      h("div", {class: "btn-group"},
        h("button", {class: "btn", type: "button", title: "Zoom in", "aria-label": "Zoom in", onclick: () => state.map.zoom(1 / 1.25)}, icon("plus", "icon-sm")),
        h("button", {class: "btn", type: "button", title: "Zoom out", "aria-label": "Zoom out", onclick: () => state.map.zoom(1.25)}, icon("minus", "icon-sm")),
        h("button", {class: "btn", type: "button", title: "Fit to view", "aria-label": "Fit to view", onclick: () => state.map.fit()}, icon("fit", "icon-sm"))),
      h("button", {class: "btn", type: "button", title: "Forget my positions and lay the mesh out afresh", onclick: () => state.map.resetLayout()}, icon("reset", "icon-sm"), "Auto layout"));
    mount(page,
      h("div", {class: "page-head"}, h("div", {}, h("h1", {}, "Mesh"),
        h("p", {id: "mesh-sub"}, "Members and links as the hub hears them through the beacon digests."))),
      h("div", {id: "alerts", class: "alerts"}),
      h("div", {id: "tiles"}),
      h("div", {class: "mesh-grid"},
        h("section", {class: "card map-card", "aria-label": "Mesh map"},
          h("div", {class: "card-head"}, h("h2", {}, "Mesh map"), legend, tools),
          mapWrap),
        h("aside", {id: "side", class: "card side", "aria-label": "Details"})),
      h("section", {class: "card"},
        h("div", {class: "card-head"},
          h("div", {class: "tabs", role: "tablist", id: "table-tabs"}),
          h("span", {class: "card-sub", id: "table-sub"})),
        h("div", {class: "card-body", id: "table"})));
    mapWrap.append(h("div", {class: "map-hint"}, "Drag members to arrange them; positions are saved for you. Scroll to zoom, drag the background to pan."));
    state.map = new MeshMap(mapWrap, {
      onSelect: select,
      onLayout: positions => api.saveLayout(positions).catch(e => toast(`Layout not saved: ${e.message}`)),
    });
    state.map.setMode(view);
    api.layout().then(l => { if (state.map) state.map.setLayout(l.positions); state.layoutLoaded = true; })
      .catch(() => { state.layoutLoaded = true; });
  }
  const d = state.data;
  if (!d) return;
  const map = d.map;
  mount($("#alerts"), alerts(map, d.status));
  if (!map) {
    mount($("#side"), h("div", {class: "empty-state"}, h("b", {}, "No data yet"), h("span", {}, "Waiting for the hub's first answer.")));
    return;
  }
  map.now_ms = d.status.now_ms;
  mount($("#tiles"), tiles(map));
  state.map.update(map, state.selection);
  mount($("#side"), sidePanel(map, state.selection, d.status.now_ms, select));
  mount($("#table-tabs"), ["members", "links"].map(t => h("button", {type: "button", role: "tab",
    class: state.table === t ? "active" : "", "aria-selected": String(state.table === t),
    onclick: () => { state.table = t; renderPage(false); }}, t === "members" ? "Members" : "Links")));
  mount($("#table"), state.table === "members"
    ? membersTable(map, state.selection, select)
    : linksTable(map, d.status.now_ms, state.selection, select));
  mount($("#table-sub"), state.table === "members"
    ? `${map.members.length} servers · ${map.hub.user_count} users on the network`
    : `${map.links.length} links`);
}

function svgLegend(status) {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 26 8");
  const l = document.createElementNS(NS, "line");
  for (const [k, v] of Object.entries({x1: 2, y1: 4, x2: 24, y2: 4})) l.setAttribute(k, v);
  l.setAttribute("class", `edge ${status}`);
  s.append(l);
  return s;
}

async function diagPage(fresh) {
  const page = $("#page");
  if (fresh) {
    mount(page, h("div", {class: "page-head"}, h("div", {}, h("h1", {}, "Diagnostics"),
      h("p", {}, "Look up users and channels, and see what the servers report about each other: disagreements and beacons."))),
    h("div", {class: "page-stack"},
      lookupPanel({lost: sessionLost}),
      h("div", {id: "diag", class: "page-stack"}, h("p", {class: "muted"}, "Loading…"))));
  }
  try {
    state.mesh = await api.mesh();
    state.compare = state.data && state.data.compare ? await api.compare().catch(() => null) : null;
  } catch (e) {
    if (e.status === 401) return sessionLost();
    mount($("#diag"), h("p", {class: "form-error"}, e.message));
    return;
  }
  if (state.route !== "diagnostics") return;
  const diag = $("#diag");
  const y = window.scrollY;
  mount(diag, diagnostics(state.mesh, state.compare));
  window.scrollTo(0, y);
}

/** What the editor and history pages need from the shell. */
function pageEnv() {
  return {session: state.session, lost: sessionLost, toast};
}

async function adminPage(title, load, render) {
  const page = $("#page");
  if (state.session.role !== "admin") {
    mount(page, adminsOnly(title));
    return;
  }
  try {
    mount(page, render(await load()));
  } catch (e) {
    if (e.status === 401) return sessionLost();
    mount(page, h("p", {class: "form-error"}, e.message));
  }
}

function renderPage(fresh) {
  switch (state.route) {
    case "mesh": return meshPage(fresh);
    case "diagnostics": return diagPage(fresh);
    case "edit":
      if (fresh) editPage($("#page"), pageEnv());
      return;
    case "history":
      if (fresh) historyPage($("#page"), pageEnv());
      return;
    case "audit":
      if (fresh) adminPage("Audit log", api.audit, auditPage);
      return;
    case "users":
      if (fresh) adminPage("Users", api.users, usersPage);
      return;
  }
}

// ---- refresh ----

async function tick() {
  clearTimeout(state.timer);
  if (!state.session) return;
  try {
    state.data = await api.map();
  } catch (e) {
    if (e.status === 401) return sessionLost();
    state.data = state.data ? {...state.data, status: {...state.data.status, hub_error: e.message}} : null;
  }
  renderTop();
  if (state.route === "mesh") meshPage(false);
  else if (state.route === "diagnostics") diagPage(false);
  // Hidden tabs do not poll; they catch up when shown.
  if (!document.hidden) state.timer = setTimeout(tick, POLL_MS);
}

/** A short message in the corner; `kind` "bad" (an error: shown longer, announced at once), "ok" or "info". Click to
 *  dismiss. */
function toast(text, kind = "info") {
  let box = document.getElementById("toasts");
  if (!box) {
    box = h("div", {id: "toasts", class: "toasts"});
    document.body.append(box);
  }
  const bad = kind === "bad";
  const t = h("div", {class: ["toast", kind], role: bad ? "alert" : "status", title: "Dismiss", onclick: () => t.remove()},
    icon(bad ? "alert" : kind === "ok" ? "check" : "shield", "icon-sm"), h("span", {}, text));
  box.append(t);
  while (box.children.length > 4) box.firstChild.remove();
  setTimeout(() => t.remove(), bad ? 10000 : 4000);
}

boot();
