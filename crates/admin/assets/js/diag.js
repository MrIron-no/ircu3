// Diagnostics: disagreements between servers, every server as the hub hears it through beacons, and the per-node
// comparison when the test harness polls every node. Users and channels are looked up on demand (lookup.js).

import {h, duration} from "./dom.js";

const short = s => (s ? String(s).slice(0, 12) : "");

function nameOf(view, id) {
  const m = (view.mesh || []).find(m => m.id === id);
  if (m && m.name) return m.name;
  const n = view.nodes.find(n => n.info && n.info.server_id === id);
  return n ? n.name : `#${id}`;
}

function card(title, sub, body) {
  return h("section", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, title), sub ? h("span", {class: "card-sub"}, sub) : null),
    h("div", {class: "card-body"}, body));
}

function table(cols, rows, empty) {
  if (!rows.length) return h("p", {class: "muted"}, empty);
  return h("div", {class: "table-wrap"}, h("table", {class: "table"},
    h("thead", {}, h("tr", {}, cols.map(c => h("th", {scope: "col"}, c)))),
    h("tbody", {}, rows)));
}

function disagreements(view) {
  return table(["What", "About", "Views"], view.disagreements.map(d => h("tr", {},
    h("td", {}, d.kind.replace(/_/g, " ")),
    h("td", {class: "name"}, d.subject),
    h("td", {class: "wrap"}, d.groups.map((g, i) => [
      i ? h("span", {class: "muted"}, "  |  ") : null,
      h("span", {class: "mono"}, d.kind === "state_hash" ? short(g.value) : g.value), ": ", g.nodes.join(", ")])))),
  "Every reachable server agrees.");
}

/** Whom `m` hears, short: "all others", "all but x, y", or the names. */
function hears(view, m) {
  if (!m.hears) return "";
  const others = (view.mesh || []).filter(o => o.id !== m.id).map(o => o.id);
  const missing = others.filter(id => !m.hears.includes(id));
  if (!m.hears.length) return h("span", {class: "muted"}, "nobody");
  if (!missing.length) return "all others";
  if (missing.length <= 3) return ["all but ", h("span", {class: "neq"}, missing.map(id => nameOf(view, id)).join(", "))];
  return m.hears.map(id => nameOf(view, id)).join(", ");
}

function beacons(view) {
  return table(["Server", "Incarnation", "Reachable", "Heard", "Interval", "Branch", "Rules", "State digest", "Applied", "Direct links", "Hears"],
    (view.mesh || []).map(m => h("tr", {class: m.reachable ? "" : "off"},
      h("td", {class: "name"}, m.name ?? `#${m.id}`),
      h("td", {class: "mono"}, m.incarnation ?? ""),
      h("td", {}, m.reachable ? h("span", {class: "badge up"}, "yes") : h("span", {class: "badge broken"}, "no")),
      h("td", {}, m.heard_ms_ago == null ? "" : `${duration(m.heard_ms_ago)} ago`),
      h("td", {}, m.interval_ms == null ? "" : `${m.interval_ms} ms`),
      h("td", {class: "mono"}, m.branch ?? ""),
      h("td", {}, m.rules_version == null ? "" : `v${m.rules_version}`),
      h("td", {class: "mono"}, m.state_digest ?? ""),
      h("td", {class: "num"}, m.applied ?? ""),
      h("td", {class: "wrap"}, (m.links || []).map(l => `${nameOf(view, l.peer)}${l.state === "established" ? "" : " (handshake)"}`).join(", ")),
      h("td", {class: "wrap", title: (m.hears || []).map(id => nameOf(view, id)).join(", ")}, hears(view, m)))),
    "No mesh section (an older hub, or nothing polled yet).");
}

function nodesTable(view) {
  const online = view.nodes.filter(n => n.online).length;
  return table(["Node", "Id", "Incarnation", "Ready", "Phase", "Majority", "Rules", "Net config", "Log", "Users", "Reachable by", "State hash"],
    view.nodes.map(n => {
      if (!n.online) {
        return h("tr", {class: "off"}, h("td", {class: "name"}, n.name),
          h("td", {colspan: 11}, h("span", {class: "badge broken"}, "offline"), " ", h("span", {class: "mono"}, n.error)));
      }
      const i = n.info;
      if (!i) {
        const m = n.mesh || {};
        return h("tr", {}, h("td", {class: "name"}, n.name), h("td", {}, m.id ?? ""), h("td", {class: "mono"}, m.incarnation ?? ""),
          h("td", {colspan: 3, class: "muted"}, `via ${view.source}: heard ${m.heard_ms_ago == null ? "?" : duration(m.heard_ms_ago)} ago`),
          h("td", {}, m.rules_version == null ? "" : `v${m.rules_version}`), h("td", {}), h("td", {}), h("td", {}),
          h("td", {}, `${n.reachable_by}/${online - 1}`),
          h("td", {class: "mono"}, `${m.state_digest ?? ""}${m.applied == null ? "" : "@" + m.applied}`, n.hash_mismatch ? h("span", {class: "neq"}, " ≠") : null));
      }
      return h("tr", {}, h("td", {class: "name"}, n.name), h("td", {}, i.server_id), h("td", {class: "mono"}, i.incarnation),
        h("td", {}, i.ready ? h("span", {class: "badge up"}, "yes") : h("span", {class: "badge asym"}, "no")),
        h("td", {}, i.halted ? h("span", {class: "badge broken"}, `halted: ${i.halted}`) : i.phase),
        h("td", {}, i.majority ? h("span", {class: "badge up"}, "yes") : h("span", {class: "badge broken"}, "no")),
        h("td", {}, `v${i.rules_version}`), h("td", {}, i.net_version == null ? "none" : `v${i.net_version}`),
        h("td", {class: "num"}, i.log_len), h("td", {class: "num"}, i.user_count),
        h("td", {}, `${n.reachable_by}/${online - 1}`),
        h("td", {class: "mono", title: i.state_hash}, short(i.state_hash), n.hash_mismatch ? h("span", {class: "neq"}, " ≠") : null));
    }), "No nodes.");
}

/** The diagnostics page for `view` (the hub's) and `compare` (every node's own view, harness only). */
export function diagnostics(view, compare) {
  const parts = [];
  if (compare) {
    parts.push(card("Every node's own view", "the test harness polls each node directly",
      [nodesTable(compare), h("h3", {class: "muted"}, "Disagreements between nodes"), disagreements(compare)]));
  }
  parts.push(card("Disagreements", `among the servers ${view.source ?? "the hub"} hears`, disagreements(view)));
  parts.push(card("Mesh through beacons", view.source ? `as ${view.source} hears it` : "", beacons(view)));
  return parts;
}
