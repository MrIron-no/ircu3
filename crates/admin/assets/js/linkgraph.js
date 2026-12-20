// The Links tab's graph of the draft: members on a ring, the configured links between them (added ones dashed in
// green, removed ones faded red). Dragging from one member to another proposes a link; clicking a link selects it
// for removal.

import {h, svg, icon} from "./dom.js";

/** The key of a link: its unordered pair, as ircu3-admin names it. */
export const linkKey = (a, b) => (a <= b ? `${a}~${b}` : `${b}~${a}`);

const W = 720;
const H = 380;
const NODE_W = 118;
const NODE_H = 34;

/** Positions on an ellipse, hubs first, in id order within a role. */
function layout(members) {
  const order = {hub: 0, gateway: 1, leaf: 2, service: 3};
  const sorted = members.slice().sort((a, b) => (order[a.role] ?? 9) - (order[b.role] ?? 9) || a.id - b.id);
  const pos = new Map();
  const n = sorted.length;
  sorted.forEach((m, i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(n, 1);
    const rx = n <= 1 ? 0 : W / 2 - NODE_W / 2 - 18;
    const ry = n <= 1 ? 0 : H / 2 - NODE_H / 2 - 16;
    pos.set(m.name, {x: W / 2 + rx * Math.cos(angle), y: H / 2 + ry * Math.sin(angle), m});
  });
  return pos;
}

/** The graph: `members` (the draft's), `rows` ({key, value: {a, b}, status}), `onPropose(a, b)`, `onRemove(key)`. */
export function linkGraph({members, rows, editable, onPropose, onRemove}) {
  const pos = layout(members);
  const root = svg("svg", {class: "linkgraph", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Configured links between the members"});
  const edges = svg("g", {});
  const nodes = svg("g", {});
  const ghost = svg("line", {class: "lg-ghost", x1: 0, y1: 0, x2: 0, y2: 0, visibility: "hidden"});
  root.append(edges, ghost, nodes);
  const bar = h("div", {class: "lg-bar"});
  let selected = null;

  const setBar = (...content) => { bar.replaceChildren(...content); };
  const hint = () => setBar(h("span", {class: "muted"}, editable
    ? "Drag from one member to another to propose a link; click a link to remove it."
    : "The links of the config."));

  for (const r of rows) {
    const a = pos.get(r.value.a);
    const b = pos.get(r.value.b);
    if (!a || !b) continue;
    const line = svg("line", {class: `lg-edge ${r.status}`, x1: a.x, y1: a.y, x2: b.x, y2: b.y});
    const hit = svg("line", {class: "lg-hit", x1: a.x, y1: a.y, x2: b.x, y2: b.y});
    hit.append(svg("title", {}, `${r.value.a} ~ ${r.value.b} (${r.status})`));
    if (editable && r.status !== "removed") {
      hit.addEventListener("click", () => {
        for (const l of edges.querySelectorAll(".lg-edge.selected")) l.classList.remove("selected");
        line.classList.add("selected");
        selected = r.key;
        setBar(h("span", {}, "Link ", h("b", {}, `${r.value.a} ~ ${r.value.b}`)),
          h("button", {class: "btn btn-sm btn-danger-ghost", type: "button", onclick: () => onRemove(selected)}, icon("x", "icon-sm"), "Remove from draft"),
          h("button", {class: "btn btn-sm btn-ghost", type: "button", onclick: () => { line.classList.remove("selected"); hint(); }}, "Cancel"));
      });
    }
    edges.append(line, hit);
  }

  const existing = new Set(rows.filter(r => r.status !== "removed").map(r => r.key));
  let drag = null;
  const point = ev => {
    const p = root.createSVGPoint();
    p.x = ev.clientX;
    p.y = ev.clientY;
    const m = root.getScreenCTM();
    return m ? p.matrixTransform(m.inverse()) : {x: 0, y: 0};
  };
  const nodeAt = ev => {
    const el = document.elementFromPoint(ev.clientX, ev.clientY);
    const g = el && el.closest ? el.closest(".lg-node") : null;
    return g ? g.dataset.name : null;
  };

  for (const [name, p] of pos) {
    const g = svg("g", {class: `lg-node ${p.m.role}`, transform: `translate(${p.x - NODE_W / 2} ${p.y - NODE_H / 2})`, dataset: {name}});
    g.append(svg("rect", {width: NODE_W, height: NODE_H, rx: 9}),
      svg("text", {x: NODE_W / 2, y: 15, "text-anchor": "middle", class: "lg-name"}, name.length > 16 ? name.slice(0, 15) + "…" : name),
      svg("text", {x: NODE_W / 2, y: 27, "text-anchor": "middle", class: "lg-role"}, `${p.m.role} · ${p.m.id}`));
    if (editable) {
      g.addEventListener("pointerdown", ev => {
        ev.preventDefault();
        drag = {from: name};
        root.setPointerCapture(ev.pointerId);
        for (const [k, v] of Object.entries({x1: p.x, y1: p.y, x2: p.x, y2: p.y})) ghost.setAttribute(k, v);
        ghost.setAttribute("visibility", "visible");
        g.classList.add("source");
      });
    }
    nodes.append(g);
  }
  if (editable) {
    root.addEventListener("pointermove", ev => {
      if (!drag) return;
      const q = point(ev);
      ghost.setAttribute("x2", q.x);
      ghost.setAttribute("y2", q.y);
      const over = nodeAt(ev);
      for (const n of nodes.querySelectorAll(".lg-node.target")) n.classList.remove("target");
      if (over && over !== drag.from) {
        const t = nodes.querySelector(`.lg-node[data-name="${CSS.escape(over)}"]`);
        if (t) t.classList.add("target");
      }
    });
    root.addEventListener("pointerup", ev => {
      if (!drag) return;
      const from = drag.from;
      drag = null;
      ghost.setAttribute("visibility", "hidden");
      for (const n of nodes.querySelectorAll(".lg-node.source, .lg-node.target")) n.classList.remove("source", "target");
      const to = nodeAt(ev);
      if (!to || to === from) return;
      if (existing.has(linkKey(from, to))) {
        setBar(h("span", {}, h("b", {}, `${from} ~ ${to}`), " is linked already."));
        return;
      }
      setBar(h("span", {}, "Propose link ", h("b", {}, `${from} ~ ${to}`), "?"),
        h("button", {class: "btn btn-sm btn-primary", type: "button", onclick: () => onPropose(from, to)}, icon("plus", "icon-sm"), "Add to draft"),
        h("button", {class: "btn btn-sm btn-ghost", type: "button", onclick: hint}, "Cancel"));
    });
  }
  hint();
  return h("div", {class: "linkgraph-wrap"}, root, bar);
}
