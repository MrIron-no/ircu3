// The mesh map: members as cards, links as lines coloured by their state, labels on links that are not up. Members
// can be dragged (positions are saved per user), the view panned and zoomed. Elements are kept per member and per
// link and updated in place on every poll, so a drag or a hover survives the refresh.
//
// The heat view colours each card by its user count instead: one hue in HEAT_STEPS bins on a square-root scale
// relative to the busiest member (so small servers still show), grey for none, hatched for members that take no
// clients. The colours and their text inks are per theme in app.css (--heat-N, --heat-ink-N).

import {h, svg, duration} from "./dom.js";

// Layout width of a card (cards themselves are as wide as their text, up to MAX_W).
const NODE_W = 200;
const MIN_W = 150;
const MAX_W = 270;
const NODE_H = 62;
const PAD = 40;

const STATUS_TEXT = {
  up: "up",
  broken: "broken",
  asymmetric: "one end only",
  member_down: "member down",
};

const ROLE_GLYPH = {hub: "H", leaf: "L", gateway: "P10", service: "S"};

/** Colour bins of the heat view; app.css defines --heat-0 … --heat-(HEAT_STEPS-1). */
const HEAT_STEPS = 6;
/** The busiest member's card is drawn this much larger; the others in between, by the same square-root scale. */
const HEAT_GROW = 0.12;

export const linkKey = l => `${l.a.name}↔${l.b.name}`;

const usersText = n => `${n} ${n === 1 ? "user" : "users"}`;

/**
 * Whether member `m` takes clients. Services and gateways never do; a hub does if the config gives it a client
 * address or users are on it. The admin does not see a node's listeners, so a hub without either counts as one that
 * takes no clients.
 */
export function takesClients(m) {
  if (m.role === "service" || m.role === "gateway") return false;
  if (m.role === "hub") return m.users > 0 || !!m.client_address;
  return true;
}

/** `m`'s share of the network's users as text ("40%", "<1%"); "" when the network has none. */
export function userShare(m, map) {
  const total = map.hub.user_count || map.members.reduce((s, x) => s + x.users, 0);
  if (!total) return "";
  const pct = (100 * m.users) / total;
  return pct > 0 && pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

/**
 * Where member `m` sits on the heat scale: kind `off` (takes no clients), `unknown` (not reachable, so its count is
 * not current), `zero`, or `users` with `t` in (0, 1], the square root of its share of the busiest member's users,
 * and its colour bin `step`.
 */
function heatOf(m, max) {
  if (!takesClients(m)) return {kind: "off"};
  if (m.reach === "down" || m.reach === "never_heard") return {kind: "unknown"};
  if (!m.users || !max) return {kind: "zero"};
  const t = Math.sqrt(m.users / max);
  return {kind: "users", t, step: Math.min(HEAT_STEPS - 1, Math.floor(t * HEAT_STEPS))};
}

/** The text of a member's second line on the map; in the heat view it leads with the user count and share. */
function memberSub(m, map, heat) {
  if (m.reach === "down") return m.heard_ms_ago != null ? `down · ${duration(m.heard_ms_ago)}` : "down";
  if (m.reach === "never_heard") return "never heard";
  const parts = [];
  if (heat) {
    if (!takesClients(m)) {
      parts.push("no clients");
    } else {
      parts.push(usersText(m.users));
      const share = userShare(m, map);
      if (m.users && share) parts.push(share);
    }
    if (m.reach === "through_others") parts.push(`via ${m.via.join(", ") || "others"}`);
  } else if (m.reach === "through_others") {
    parts.push(`via ${m.via.join(", ") || "others"}`);
  } else {
    parts.push(usersText(m.users));
  }
  if (m.links_total) parts.push(`${m.links_up}/${m.links_total} links`);
  return parts.join(" · ");
}

/** The tooltip of member `m`. */
function memberTitle(m, map) {
  const share = userShare(m, map);
  const users = !takesClients(m) ? "takes no clients"
    : `${usersText(m.users)}${share ? ` (${share} of the network)` : ""}`;
  return `${m.name} (${m.role || "not in the config"}): ${memberSub(m, map, false)}\n${users}\n${versionText(m)}`;
}

/** Member `m`'s version for its card and tooltip: its version string, or why it is not known. */
export function versionText(m) {
  if (m.version) return m.version_differs ? `${m.version} (differs)` : m.version;
  return m.reach === "never_heard" ? "version not known" : "version unknown (mesh protocol 1)";
}

function truncate(s, n) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

/** Default positions for the members `missing` from `pos`: hubs on a circle, the others outside, near their hubs. */
function autoLayout(map, pos) {
  const members = map.members;
  const hubs = members.filter(m => m.role === "hub" || (m.role == null && m.reach === "hub"));
  const rest = members.filter(m => !hubs.includes(m));
  const r1 = Math.max(190, (hubs.length * (NODE_W + 70)) / (2 * Math.PI));
  const angle = {};
  hubs.forEach((m, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(hubs.length, 1);
    angle[m.name] = a;
    if (!pos[m.name]) pos[m.name] = hubs.length === 1 ? [0, 0] : [r1 * Math.cos(a), r1 * Math.sin(a)];
  });
  const neighbours = name => map.links
    .filter(l => l.configured && (l.a.name === name || l.b.name === name))
    .map(l => (l.a.name === name ? l.b.name : l.a.name));
  const wanted = rest.map((m, i) => {
    const hubAngles = neighbours(m.name).filter(n => n in angle).map(n => angle[n]);
    let a;
    if (hubAngles.length) {
      const x = hubAngles.reduce((s, v) => s + Math.cos(v), 0);
      const y = hubAngles.reduce((s, v) => s + Math.sin(v), 0);
      a = Math.atan2(y, x);
      if (Math.hypot(x, y) < 1e-6) a = hubAngles[0] + Math.PI / 2;
    } else {
      a = Math.PI / 2 + (2 * Math.PI * i) / Math.max(rest.length, 1);
    }
    return {m, a};
  }).sort((p, q) => p.a - q.a);
  const r2 = Math.max(r1 + 180, (wanted.length * (NODE_W + 40)) / (2 * Math.PI));
  // Keep neighbours on the outer ring apart.
  const minGap = (NODE_W + 24) / r2;
  for (let i = 1; i < wanted.length; i++) {
    if (wanted[i].a - wanted[i - 1].a < minGap) wanted[i].a = wanted[i - 1].a + minGap;
  }
  for (const {m, a} of wanted) {
    if (!pos[m.name]) pos[m.name] = [r2 * Math.cos(a), r2 * Math.sin(a)];
  }
}

export class MeshMap {
  constructor(container, {onSelect, onLayout}) {
    this.container = container;
    this.onSelect = onSelect;
    this.onLayout = onLayout;
    this.map = null;
    this.saved = {};
    this.pos = {};
    this.selection = null;
    this.view = null;
    this.nodes = new Map();
    this.edges = new Map();
    this.labels = new Map();
    this.drag = null;
    this.saveTimer = 0;
    this.mode = "normal";
    this.heatMax = 0;

    this.edgeLayer = svg("g", {class: "edges"});
    this.labelLayer = svg("g", {class: "labels"});
    this.nodeLayer = svg("g", {class: "nodes"});
    // The heat view's fill for members that take no clients.
    const hatch = svg("pattern", {id: "heat-off", width: 7, height: 7, patternUnits: "userSpaceOnUse",
      patternTransform: "rotate(45)"},
    svg("rect", {class: "hatch-bg", width: 7, height: 7}),
    svg("line", {class: "hatch-line", x1: 0, y1: 0, x2: 0, y2: 7}));
    this.root = svg("svg", {class: "map", role: "img", "aria-label": "Mesh map", preserveAspectRatio: "xMidYMid meet"},
      svg("defs", {}, hatch), this.edgeLayer, this.labelLayer, this.nodeLayer);
    this.heatMaxText = h("span", {});
    // Two columns: the grey "0" swatch over its tick, the ramp over "1 … busiest"; then the "no clients" swatch.
    this.heatLegend = h("div", {class: "heat-legend", hidden: true},
      h("div", {class: "heat-title", title: "Square-root scale, relative to the busiest member"},
        "Users", h("span", {class: "muted"}, " · √ scale")),
      h("div", {class: "heat-scale"},
        h("span", {class: "heat-sw heat-zero"}),
        h("span", {class: "heat-ramp"},
          Array.from({length: HEAT_STEPS}, (_, i) => h("span", {class: `heat-sw heat-${i}`}))),
        h("span", {}, "0"),
        h("span", {class: "heat-ends"}, h("span", {}, "1"), this.heatMaxText)),
      h("div", {class: "heat-row"}, h("span", {class: "heat-sw heat-off"}), "no clients"));
    container.append(this.root, this.heatLegend);
    this.root.addEventListener("pointerdown", e => this.pointerDown(e));
    this.root.addEventListener("pointermove", e => this.pointerMove(e));
    this.root.addEventListener("pointerup", e => this.pointerUp(e));
    this.root.addEventListener("pointercancel", e => this.pointerUp(e));
    this.root.addEventListener("wheel", e => this.wheel(e), {passive: false});
  }

  /** The user's saved positions (from /api/layout). */
  setLayout(positions) {
    this.saved = {...(positions || {})};
    this.pos = {...this.saved};
    if (this.map) {
      autoLayout(this.map, this.pos);
      this.place();
      this.fit();
    }
  }

  /** Forgets the saved positions and lays the mesh out afresh. */
  resetLayout() {
    this.saved = {};
    this.pos = {};
    if (this.map) {
      autoLayout(this.map, this.pos);
      this.place();
      this.fit();
    }
    this.onLayout({});
  }

  update(map, selection) {
    const first = !this.map;
    this.map = map;
    this.selection = selection;
    autoLayout(map, this.pos);
    this.syncEdges();
    this.syncNodes();
    this.place();
    if (first || !this.view) this.fit();
  }

  /** Switches between the `normal` view and the `heat` view (cards coloured by their users). */
  setMode(mode) {
    this.mode = mode === "heat" ? "heat" : "normal";
    this.root.classList.toggle("heat", this.mode === "heat");
    this.heatLegend.hidden = this.mode !== "heat";
    if (this.map) {
      this.syncNodes();
      this.place();
    }
  }

  select(selection) {
    this.selection = selection;
    if (this.map) {
      this.syncEdges();
      this.syncNodes();
      this.place();
    }
  }

  // ---- elements ----

  syncNodes() {
    const live = new Set();
    const heat = this.mode === "heat";
    this.heatMax = Math.max(0, ...this.map.members
      .filter(m => takesClients(m) && m.reach !== "down" && m.reach !== "never_heard").map(m => m.users));
    this.heatMaxText.textContent = String(this.heatMax);
    for (const m of this.map.members) {
      live.add(m.name);
      let n = this.nodes.get(m.name);
      if (!n) {
        n = this.makeNode(m.name);
        this.nodes.set(m.name, n);
        this.nodeLayer.append(n.g);
      }
      const sel = this.selection;
      const selected = sel && sel.kind === "member" && sel.name === m.name;
      const hv = heatOf(m, this.heatMax);
      n.scale = heat && hv.kind === "users" ? 1 + HEAT_GROW * hv.t : 1;
      const heatClass = !heat ? null : hv.kind === "users" ? `heat-${hv.step}` : `heat-${hv.kind}`;
      n.g.setAttribute("class", ["node", m.reach, m.state_differs && "differs", selected && "selected",
        this.drag && this.drag.name === m.name && this.drag.moved && "dragging", heatClass].filter(Boolean).join(" "));
      const name = truncate(m.name, 30);
      const sub = truncate(memberSub(m, this.map, heat), 38);
      const ver = truncate(m.version || (m.reach === "never_heard" ? "" : "version unknown"), 40);
      n.name.textContent = name;
      n.sub.textContent = sub;
      n.ver.textContent = ver;
      n.ver.setAttribute("class", m.version_differs ? "ver differs" : m.version ? "ver" : "ver unknown");
      this.size(n, Math.max(name.length * 7.6, sub.length * 6.1, ver.length * 5.8));
      n.role.textContent = ROLE_GLYPH[m.role] || "?";
      n.you.style.display = m.reach === "hub" ? "" : "none";
      n.title.textContent = memberTitle(m, this.map);
    }
    for (const [name, n] of this.nodes) {
      if (!live.has(name)) {
        n.g.remove();
        this.nodes.delete(name);
      }
    }
  }

  makeNode(name) {
    const title = svg("title");
    const name_ = svg("text", {class: "name", x: 52, y: 22});
    const sub = svg("text", {class: "sub", x: 52, y: 38});
    const ver = svg("text", {class: "ver", x: 52, y: 52});
    const role = svg("text", {class: "role", x: 26, y: NODE_H / 2 + 3.5, "text-anchor": "middle"});
    const you = svg("g", {},
      svg("rect", {class: "you-bg", width: 30, height: 16, rx: 8}),
      svg("text", {class: "you", x: 15, y: 11, "text-anchor": "middle"}, "YOU"));
    const ring = svg("rect", {class: "ring", x: -5, y: -5, height: NODE_H + 10, rx: 16});
    const shadow = svg("rect", {class: "shadow", x: 0, y: 3, height: NODE_H, rx: 12});
    const bg = svg("rect", {class: "card-bg", height: NODE_H, rx: 12});
    const g = svg("g", {class: "node", dataset: {name}, tabindex: 0},
      title,
      ring, shadow, bg,
      svg("circle", {class: "badge-bg", cx: 26, cy: NODE_H / 2, r: 17}),
      role, name_, sub, ver, you);
    g.addEventListener("keydown", e => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        this.onSelect({kind: "member", name});
      }
    });
    const n = {g, name: name_, sub, ver, role, you, title, ring, shadow, bg, w: 0, scale: 1};
    this.size(n, 0);
    return n;
  }

  /** Sizes card `n` for text `textWidth` wide. */
  size(n, textWidth) {
    const w = Math.round(Math.min(MAX_W, Math.max(MIN_W, 52 + textWidth + 16)));
    if (w === n.w) return;
    n.w = w;
    n.ring.setAttribute("width", w + 10);
    n.shadow.setAttribute("width", w);
    n.bg.setAttribute("width", w);
    n.you.setAttribute("transform", `translate(${w - 34}, -8)`);
  }

  syncEdges() {
    const live = new Set();
    const sel = this.selection;
    for (const l of this.map.links) {
      const key = linkKey(l);
      live.add(key);
      let e = this.edges.get(key);
      if (!e) {
        e = this.makeEdge(l);
        this.edges.set(key, e);
        this.edgeLayer.append(e.g);
      }
      const touchesSelected = sel && sel.kind === "member" && (l.a.name === sel.name || l.b.name === sel.name);
      const selected = sel && sel.kind === "link" && sel.key === key;
      const dim = sel && ((sel.kind === "member" && !touchesSelected) || (sel.kind === "link" && !selected));
      e.line.setAttribute("class", ["edge", l.status, !l.configured && "unconfigured", dim && "dim",
        selected && "selected"].filter(Boolean).join(" "));
      e.glow.setAttribute("class", `edge-glow ${l.status}`);
      e.glow.style.display = l.status === "broken" || l.status === "asymmetric" ? "" : "none";
      e.title.textContent = linkTitle(l);

      let lab = this.labels.get(key);
      if (l.status !== "up") {
        if (!lab) {
          lab = this.makeLabel(key);
          this.labels.set(key, lab);
          this.labelLayer.append(lab.g);
        }
        const since = l.since_ms ? duration(this.map.now_ms - l.since_ms) : "";
        const text = `${STATUS_TEXT[l.status]}${since ? " · " + (l.since_exact ? "" : "≥ ") + since : ""}`;
        lab.text.textContent = text;
        const w = Math.round(text.length * 6.1 + 18);
        lab.rect.setAttribute("x", -w / 2);
        lab.rect.setAttribute("width", w);
        lab.g.setAttribute("class", `edge-label ${l.status}`);
        lab.g.style.opacity = dim ? 0.25 : 1;
      } else if (lab) {
        lab.g.remove();
        this.labels.delete(key);
      }
    }
    for (const [key, e] of this.edges) {
      if (!live.has(key)) {
        e.g.remove();
        this.edges.delete(key);
      }
    }
    for (const [key, lab] of this.labels) {
      if (!live.has(key)) {
        lab.g.remove();
        this.labels.delete(key);
      }
    }
  }

  makeEdge(l) {
    const key = linkKey(l);
    const title = svg("title");
    const glow = svg("line", {class: "edge-glow"});
    const line = svg("line", {class: "edge"});
    const hit = svg("line", {class: "edge-hit", dataset: {link: key}}, title);
    return {g: svg("g", {}, glow, line, hit), glow, line, hit, title};
  }

  makeLabel(key) {
    const rect = svg("rect", {y: -10, height: 20, rx: 10});
    const text = svg("text", {y: 3.8, "text-anchor": "middle"});
    return {g: svg("g", {class: "edge-label", dataset: {link: key}}, rect, text), rect, text};
  }

  /** Moves every element to the current positions. */
  place() {
    if (!this.map) return;
    for (const [name, n] of this.nodes) {
      const [x, y] = this.pos[name] || [0, 0];
      const k = n.scale;
      n.g.setAttribute("transform", k === 1 ? `translate(${x - n.w / 2}, ${y - NODE_H / 2})`
        : `translate(${x - (n.w * k) / 2}, ${y - (NODE_H * k) / 2}) scale(${k.toFixed(3)})`);
    }
    for (const l of this.map.links) {
      const key = linkKey(l);
      const e = this.edges.get(key);
      if (!e) continue;
      const [x1, y1] = this.pos[l.a.name] || [0, 0];
      const [x2, y2] = this.pos[l.b.name] || [0, 0];
      for (const el of [e.glow, e.line, e.hit]) {
        el.setAttribute("x1", x1);
        el.setAttribute("y1", y1);
        el.setAttribute("x2", x2);
        el.setAttribute("y2", y2);
      }
      const lab = this.labels.get(key);
      if (lab) lab.g.setAttribute("transform", `translate(${(x1 + x2) / 2}, ${(y1 + y2) / 2})`);
    }
  }

  // ---- view ----

  setView(v) {
    this.view = v;
    this.root.setAttribute("viewBox", `${v.x} ${v.y} ${v.w} ${v.h}`);
  }

  fit() {
    const pts = [...this.nodes].filter(([n]) => this.pos[n]).map(([n, el]) => [...this.pos[n], el.w * el.scale]);
    if (!pts.length) {
      this.setView({x: -400, y: -300, w: 800, h: 600});
      return;
    }
    const ys = pts.map(p => p[1]);
    const minX = Math.min(...pts.map(p => p[0] - p[2] / 2)) - PAD;
    const maxX = Math.max(...pts.map(p => p[0] + p[2] / 2)) + PAD;
    const minY = Math.min(...ys) - NODE_H / 2 - PAD;
    const maxY = Math.max(...ys) + NODE_H / 2 + PAD;
    const w = Math.max(maxX - minX, 520);
    const h = Math.max(maxY - minY, 380);
    this.setView({x: (minX + maxX) / 2 - w / 2, y: (minY + maxY) / 2 - h / 2, w, h});
  }

  zoom(factor, cx, cy) {
    const v = this.view;
    if (!v) return;
    const w = Math.min(Math.max(v.w * factor, 200), 20000);
    const k = w / v.w;
    const px = cx ?? v.x + v.w / 2;
    const py = cy ?? v.y + v.h / 2;
    this.setView({x: px - (px - v.x) * k, y: py - (py - v.y) * k, w, h: v.h * k});
  }

  /** Screen point -> map units. */
  toMap(e) {
    const m = this.root.getScreenCTM();
    if (!m) return [0, 0];
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    return [p.x, p.y];
  }

  // ---- pointer ----

  pointerDown(e) {
    if (e.button !== 0) return;
    const node = e.target.closest(".node");
    const link = e.target.closest("[data-link]");
    const [x, y] = this.toMap(e);
    if (node) {
      const name = node.dataset.name;
      const [px, py] = this.pos[name] || [0, 0];
      this.drag = {kind: "node", name, dx: px - x, dy: py - y, sx: e.clientX, sy: e.clientY, moved: false};
    } else if (link) {
      this.drag = {kind: "link", key: link.dataset.link, sx: e.clientX, sy: e.clientY, moved: false};
    } else {
      this.drag = {kind: "pan", sx: e.clientX, sy: e.clientY, view: {...this.view}, moved: false};
    }
    try { this.root.setPointerCapture(e.pointerId); } catch (err) { /* not an active pointer */ }
  }

  pointerMove(e) {
    const d = this.drag;
    if (!d) return;
    if (!d.moved && Math.hypot(e.clientX - d.sx, e.clientY - d.sy) < 4) return;
    d.moved = true;
    if (d.kind === "node") {
      const [x, y] = this.toMap(e);
      this.pos[d.name] = [Math.round(x + d.dx), Math.round(y + d.dy)];
      const n = this.nodes.get(d.name);
      if (n) n.g.classList.add("dragging");
      this.place();
    } else if (d.kind === "pan") {
      const rect = this.root.getBoundingClientRect();
      const scale = Math.max(d.view.w / rect.width, d.view.h / rect.height);
      this.root.classList.add("panning");
      this.setView({...d.view, x: d.view.x - (e.clientX - d.sx) * scale, y: d.view.y - (e.clientY - d.sy) * scale});
    }
  }

  pointerUp(e) {
    const d = this.drag;
    this.drag = null;
    this.root.classList.remove("panning");
    try { this.root.releasePointerCapture(e.pointerId); } catch (err) { /* not captured */ }
    if (!d) return;
    if (d.kind === "node") {
      const n = this.nodes.get(d.name);
      if (n) n.g.classList.remove("dragging");
      if (d.moved) this.scheduleSave();
      else this.onSelect({kind: "member", name: d.name});
    } else if (d.kind === "link" && !d.moved) {
      this.onSelect({kind: "link", key: d.key});
    } else if (d.kind === "pan" && !d.moved) {
      this.onSelect(null);
    }
  }

  wheel(e) {
    e.preventDefault();
    const [x, y] = this.toMap(e);
    this.zoom(e.deltaY > 0 ? 1.12 : 1 / 1.12, x, y);
  }

  scheduleSave() {
    clearTimeout(this.saveTimer);
    this.saveTimer = setTimeout(() => {
      const positions = {};
      for (const name of this.nodes.keys()) {
        const p = this.pos[name];
        if (p) positions[name] = [Math.round(p[0]), Math.round(p[1])];
      }
      this.saved = positions;
      this.onLayout(positions);
    }, 400);
  }
}

export function linkTitle(l) {
  const end = e => `${e.name}: ${e.up ? e.report : "down"}${e.reasons.length ? " (" + e.reasons.map(r => r.text).join("; ") + ")" : ""}`;
  return `${l.a.name} ↔ ${l.b.name}: ${STATUS_TEXT[l.status]}${l.configured ? "" : ", not in the config"}\n${end(l.a)}\n${end(l.b)}`;
}

export {STATUS_TEXT};
