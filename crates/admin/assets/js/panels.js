// The mesh page around the map: alerts, status tiles, the side panel (a member, a link, or the open problems) and
// the members and links tables.

import {h, icon, duration, plural} from "./dom.js";
import {linkKey, STATUS_TEXT, takesClients, userShare, versionText} from "./mesh.js";

const REACH = {
  hub: ["accent", "this hub"],
  direct: ["up", "reachable"],
  through_others: ["info", "through others"],
  down: ["down", "down"],
  never_heard: ["down", "never heard"],
};

const STATUS_CLASS = {up: "up", broken: "broken", asymmetric: "asym", member_down: "down"};

export function reachBadge(m) {
  const [cls, text] = REACH[m.reach] || ["down", m.reach];
  return h("span", {class: `badge ${cls}`}, text);
}

export function statusBadge(l) {
  return h("span", {class: `badge ${STATUS_CLASS[l.status]}`}, STATUS_TEXT[l.status]);
}

function since(l, now) {
  if (l.status === "up" && !l.since_exact) return "";
  const d = duration(now - l.since_ms);
  return l.since_exact ? `for ${d}` : `for at least ${d}`;
}

// ---- alerts ----

export function alerts(map, status) {
  const out = [];
  if (status.hub_error) {
    out.push(h("div", {class: "alert bad"}, icon("alert"),
      h("div", {}, h("b", {}, "The hub does not answer. "),
        map ? `Showing what it said ${duration(status.now_ms - status.updated_ms)} ago. ` : "",
        h("span", {class: "mono"}, status.hub_error))));
  }
  if (!map) return out;
  const now = status.now_ms;
  for (const l of map.links.filter(l => l.configured && l.status === "broken")) {
    out.push(h("div", {class: "alert bad"}, icon("link"),
      h("div", {}, h("b", {}, `${l.a.name} ↔ ${l.b.name} is broken`),
        ` ${since(l, now)}: both ends are up but neither reports the link. `,
        h("span", {class: "muted"}, endsText(l)))));
  }
  for (const l of map.links.filter(l => l.configured && l.status === "asymmetric")) {
    out.push(h("div", {class: "alert warn"}, icon("link"),
      h("div", {}, h("b", {}, `${l.a.name} ↔ ${l.b.name}: one end only`),
        ` ${since(l, now)}. `, h("span", {class: "muted"}, endsText(l)))));
  }
  if (!map.tiles.majority) {
    out.push(h("div", {class: "alert bad"}, icon("vote"),
      h("div", {}, h("b", {}, "No majority. "),
        `${map.hub.name} reaches ${map.tiles.votes_reachable} of ${map.tiles.votes_total} votes: network-wide changes wait until the split heals.`)));
  }
  if (map.hub.halted) {
    out.push(h("div", {class: "alert bad"}, icon("alert"), h("div", {}, h("b", {}, `${map.hub.name} halted: `), map.hub.halted)));
  }
  return out;
}

function endsText(l) {
  return [l.a, l.b].map(e => `${e.name}: ${e.reasons.map(r => r.text).join("; ") || e.report}`).join(" · ");
}

// ---- tiles ----

function tile(cls, label, iconName, value, foot) {
  return h("div", {class: `card tile ${cls}`},
    h("div", {class: "tile-label"}, icon(iconName, "icon-sm"), label),
    h("div", {class: "tile-value"}, value),
    foot);
}

export function tiles(map) {
  const t = map.tiles;
  const members = tile(t.down ? "warn" : "ok", "Members", "server",
    [h("span", {class: "em"}, t.reachable), h("small", {}, `of ${t.members} reachable`)],
    h("div", {class: "tile-foot"},
      h("span", {class: "badge up"}, `${t.direct} direct`),
      t.through_others ? h("span", {class: "badge info"}, `${t.through_others} through others`) : null,
      t.down ? h("span", {class: "badge down"}, `${t.down} down`) : null));
  const problems = t.links_broken + t.links_asymmetric + t.links_member_down;
  const links = tile(t.links_broken ? "bad" : problems ? "warn" : "ok", "Links", "link",
    [h("span", {class: "em"}, t.links_up), h("small", {}, `of ${t.links} up`)],
    h("div", {class: "tile-foot"},
      h("span", {class: `badge ${t.links_broken ? "broken" : "down"}`}, `${t.links_broken} broken`),
      t.links_asymmetric ? h("span", {class: "badge asym"}, `${t.links_asymmetric} one end only`) : null,
      t.links_member_down ? h("span", {class: "badge down"}, `${t.links_member_down} to down members`) : null,
      t.links_unconfigured ? h("span", {class: "badge plain"}, `${t.links_unconfigured} not in the config`) : null));
  const need = Math.floor(t.votes_total / 2) + 1;
  const pct = t.votes_total ? (100 * t.votes_reachable) / t.votes_total : 0;
  const bar = h("span");
  bar.style.width = `${pct}%`;
  const mark = h("i");
  mark.style.left = `${t.votes_total ? (100 * need) / t.votes_total : 50}%`;
  const majority = tile(t.majority ? "ok" : "bad", "Majority", "vote",
    [h("span", {class: "em"}, t.majority ? "Yes" : "No"), h("small", {}, `${t.votes_reachable} of ${t.votes_total} votes`)],
    [h("div", {class: "meter", title: `${need} votes needed`}, bar, mark),
      h("div", {class: "tile-foot"}, `${need} needed`)]);
  const sync = tile(t.state_differs ? "warn" : "ok", "State", "layers",
    [h("span", {class: "em"}, t.state_differs ? plural(t.state_differs, "differs", "differ") : "In sync")],
    h("div", {class: "tile-foot"}, `rules v${map.hub.rules_version}`,
      map.config ? ` · config v${map.config.version}` : " · no signed config"));
  const p = t.p10;
  let p10;
  if (!p.configured) {
    p10 = tile("neutral", "P10 border", "gate", [h("small", {}, "none configured")],
      h("div", {class: "tile-foot"}, "no [p10] table in the config"));
  } else {
    const ok = p.gateway_reachable;
    p10 = tile(ok ? "ok" : "bad", "P10 border", "gate",
      [h("span", {class: "em text", title: p.gateway}, p.gateway)],
      h("div", {class: "tile-foot"}, h("span", {class: `badge ${ok ? "up" : "broken"}`}, ok ? "gateway reachable" : "gateway down"), p.name,
        p.uplinks.length ? ` · uplink ${p.uplinks.join(", ")}` : "",
        map.hub.name === p.gateway ? ` · gate ${p.hub_gate.replace(/_/g, " ")}` : ""));
  }
  return h("div", {class: "tiles"}, members, links, majority, sync, versionsTile(map), p10);
}

/**
 * How many members run each version (`map.versions`, most first): one version is "ok", more a warning naming the one
 * the others differ from; members whose version is unknown (mesh protocol 1) are counted apart.
 */
function versionsTile(map) {
  const all = map.versions || [];
  const known = all.filter(v => v.version != null);
  const unknown = all.find(v => v.version == null);
  const common = known.find(v => v.common);
  const value = known.length === 0
    ? [h("small", {}, "none reported")]
    : known.length === 1
      ? [h("span", {class: "em text", title: known[0].version}, known[0].version)]
      : [h("span", {class: "em"}, known.length), h("small", {}, "versions")];
  const badge = v => h("span", {class: `badge version ${v.version == null ? "down" : v.common ? "up" : "asym"}`,
    title: `${v.version ?? "unknown (mesh protocol 1)"}: ${v.members.join(", ")}`},
    h("b", {}, v.members.length), h("span", {}, v.version ?? "unknown"));
  return tile(known.length > 1 ? "warn" : known.length ? "ok" : "neutral", "Versions", "tag", value,
    h("div", {class: "tile-foot"},
      known.length > 1 && common ? h("span", {class: "muted"}, `most run ${common.version}`) : null,
      known.length > 1 || unknown ? all.map(badge) : plural(known[0] ? known[0].members.length : 0, "member")));
}

// ---- side panel ----

function reasonList(end) {
  if (!end.reasons.length) return [h("div", {class: "reason"}, h("span", {class: "muted"}, end.report === "established" ? "reports the link established" : end.report))];
  return end.reasons.map(r => h("div", {class: "reason"}, r.text));
}

function linkItem(l, from, now, onSelect) {
  const peer = l.a.name === from ? l.b : l.a;
  const mine = l.a.name === from ? l.a : l.b;
  const notes = [];
  if (l.status !== "up") {
    for (const e of [mine, peer]) {
      for (const r of e.reasons) notes.push(h("div", {class: "reason"}, h("b", {}, `${e.name}:`), r.text));
    }
  }
  return h("li", {class: "link-item", onclick: () => onSelect({kind: "link", key: linkKey(l)})},
    h("div", {class: "row"},
      h("span", {class: `dot ${STATUS_CLASS[l.status]}`}),
      h("span", {class: "peer"}, peer.name),
      statusBadge(l),
      l.configured ? null : h("span", {class: "badge plain"}, "not in config"),
      h("span", {class: "since"}, since(l, now))),
    notes);
}

/** A member's user count with its share of the network's users, or that it takes no clients. */
function memberUsers(map, m) {
  if (!takesClients(m)) return m.users ? `${m.users}` : h("span", {class: "muted"}, "takes no clients");
  const share = userShare(m, map);
  return share ? [`${m.users} `, h("span", {class: "muted"}, `(${share} of the network)`)] : `${m.users}`;
}

function memberPanel(map, m, now, onSelect) {
  const links = map.links.filter(l => l.a.name === m.name || l.b.name === m.name)
    .sort((x, y) => order(x) - order(y));
  const heard = m.reach === "hub" ? "this hub" : m.heard_ms_ago == null ? "never" : `${duration(m.heard_ms_ago)} ago`;
  return [
    h("div", {class: "side-head"},
      h("div", {class: "spacer"},
        h("h2", {}, m.name),
        h("div", {class: "sub"}, m.role ? `${m.role} · ${plural(m.votes, "vote")}` : "not in the network config")),
      reachBadge(m),
      h("button", {class: "btn btn-icon btn-ghost", type: "button", "aria-label": "Close", onclick: () => onSelect(null)}, icon("x"))),
    h("div", {class: "side-section"},
      h("dl", {class: "kv"},
        h("dt", {}, "Id"), h("dd", {class: "mono"}, m.id),
        h("dt", {}, "Address"), h("dd", {class: "mono"}, m.address || "—"),
        h("dt", {}, "Users"), h("dd", {}, memberUsers(map, m)),
        h("dt", {}, "Last heard"), h("dd", {}, heard),
        m.reach === "through_others" ? [h("dt", {}, "Reached via"), h("dd", {}, m.via.join(", ") || "—")] : null,
        m.heard_by.length ? [h("dt", {}, "Still heard by"), h("dd", {}, m.heard_by.join(", "))] : null,
        h("dt", {}, "Incarnation"), h("dd", {class: "mono"}, m.incarnation ?? "—"),
        h("dt", {}, "Rules"), h("dd", {}, m.rules_version != null ? `v${m.rules_version}` : "—"),
        h("dt", {}, "Version"), h("dd", {class: "mono"},
          m.version || h("span", {class: "muted"}, m.reach === "never_heard" ? "—" : "unknown (mesh protocol 1)"),
          m.version_differs ? h("span", {class: "badge asym"}, "differs") : null),
        h("dt", {}, "State"), h("dd", {class: "mono"}, m.state || "—", m.state_differs ? h("span", {class: "badge asym"}, "differs") : null),
        m.branch ? [h("dt", {}, "Branch"), h("dd", {class: "mono"}, m.branch)] : null)),
    h("div", {class: "side-section"},
      h("h3", {}, `Links · ${m.links_up}/${m.links_total} up`),
      links.length ? h("ul", {class: "link-list"}, links.map(l => linkItem(l, m.name, now, onSelect)))
        : h("p", {class: "muted"}, "No links.")),
  ];
}

function endCard(e) {
  const cls = !e.up ? "down" : e.report === "established" ? "up" : e.report === "handshake" ? "asym" : "broken";
  const text = !e.up ? "down" : {established: "reports it established", handshake: "handshake", absent: "does not report it", unknown: "no link report"}[e.report];
  return h("div", {class: "end"},
    h("div", {class: "end-head"}, h("span", {class: `dot ${cls}`}), e.name, h("span", {class: "spacer"}),
      h("span", {class: "muted"}, text)),
    e.reasons.map(r => h("div", {class: "reason"}, r.text)));
}

function linkPanel(l, now, onSelect) {
  return [
    h("div", {class: "side-head"},
      h("div", {class: "spacer"},
        h("h2", {}, `${l.a.name} ↔ ${l.b.name}`),
        h("div", {class: "sub"}, l.configured ? "configured link" : "not in the network config")),
      statusBadge(l),
      h("button", {class: "btn btn-icon btn-ghost", type: "button", "aria-label": "Close", onclick: () => onSelect(null)}, icon("x"))),
    h("div", {class: "side-section"},
      h("dl", {class: "kv"},
        h("dt", {}, "State"), h("dd", {}, STATUS_TEXT[l.status]),
        h("dt", {}, "Since"), h("dd", {}, l.since_exact
          ? `${new Date(l.since_ms).toLocaleString()} (${duration(now - l.since_ms)})`
          : `at least ${duration(now - l.since_ms)} (since ircu3-admin first saw it)`))),
    h("div", {class: "side-section"},
      h("h3", {}, "Each end"),
      h("div", {class: "ends"}, endCard(l.a), endCard(l.b)),
      h("p", {class: "muted"}, "Reasons come from the hub's beacon digests; hold-downs and dial errors are known for the hub's own links only.")),
    h("div", {class: "side-section"},
      h("div", {class: "row"},
        h("button", {class: "btn", type: "button", onclick: () => onSelect({kind: "member", name: l.a.name})}, l.a.name),
        " ",
        h("button", {class: "btn", type: "button", onclick: () => onSelect({kind: "member", name: l.b.name})}, l.b.name))),
  ];
}

function order(l) {
  return {broken: 0, asymmetric: 1, member_down: 2, up: 3}[l.status];
}

function overview(map, now, onSelect) {
  const bad = map.links.filter(l => l.status !== "up" && (l.configured || l.status !== "member_down"))
    .sort((x, y) => order(x) - order(y));
  const down = map.members.filter(m => m.member && (m.reach === "down" || m.reach === "never_heard"));
  const head = h("div", {class: "side-head"},
    h("div", {class: "spacer"}, h("h2", {}, "Open problems"),
      h("div", {class: "sub"}, `as ${map.hub.name} sees the mesh`)));
  if (!bad.length && !down.length) {
    return [head, h("div", {class: "empty-state"},
      h("div", {class: "big"}, icon("check")),
      h("b", {}, "All clear"),
      h("span", {}, `${plural(map.tiles.members, "member")} reachable, ${plural(map.tiles.links_up, "link")} up.`),
      h("span", {class: "muted"}, "Select a member or a link for details."))];
  }
  return [head,
    down.length ? h("div", {class: "side-section"}, h("h3", {}, "Members down"),
      h("ul", {class: "link-list"}, down.map(m => h("li", {class: "link-item", onclick: () => onSelect({kind: "member", name: m.name})},
        h("div", {class: "row"}, h("span", {class: "dot down"}), h("span", {class: "peer"}, m.name), reachBadge(m),
          h("span", {class: "since"}, m.heard_ms_ago != null ? `${duration(m.heard_ms_ago)} ago` : "")),
        m.heard_by.length ? h("div", {class: "reason"}, `still heard by ${m.heard_by.join(", ")}`) : null)))) : null,
    bad.length ? h("div", {class: "side-section"}, h("h3", {}, "Links"),
      h("ul", {class: "link-list"}, bad.map(l => h("li", {class: "link-item", onclick: () => onSelect({kind: "link", key: linkKey(l)})},
        h("div", {class: "row"}, h("span", {class: `dot ${STATUS_CLASS[l.status]}`}),
          h("span", {class: "peer"}, `${l.a.name} ↔ ${l.b.name}`), statusBadge(l),
          h("span", {class: "since"}, duration(now - l.since_ms))),
        [l.a, l.b].flatMap(e => e.reasons.map(r => h("div", {class: "reason"}, h("b", {}, `${e.name}:`), r.text)))))))
      : null];
}

export function sidePanel(map, selection, now, onSelect) {
  if (selection && selection.kind === "member") {
    const m = map.members.find(x => x.name === selection.name);
    if (m) return memberPanel(map, m, now, onSelect);
  }
  if (selection && selection.kind === "link") {
    const l = map.links.find(x => linkKey(x) === selection.key);
    if (l) return linkPanel(l, now, onSelect);
  }
  return overview(map, now, onSelect);
}

// ---- tables ----

export function membersTable(map, selection, onSelect) {
  const rows = map.members.map(m => {
    const selected = selection && selection.kind === "member" && selection.name === m.name;
    return h("tr", {class: ["clickable", selected && "selected", !m.member && "off"], onclick: () => onSelect({kind: "member", name: m.name})},
      h("td", {class: "mono num"}, m.id),
      h("td", {class: "name"}, m.name),
      h("td", {}, m.role || h("span", {class: "muted"}, "not in config")),
      h("td", {class: "num"}, m.votes),
      h("td", {class: "mono"}, m.address || h("span", {class: "muted"}, "—")),
      h("td", {class: "num"}, m.users),
      h("td", {title: m.via.length ? `via ${m.via.join(", ")}` : null}, reachBadge(m)),
      h("td", {class: "num"}, m.links_total ? `${m.links_up}/${m.links_total}` : "—"),
      h("td", {}, m.rules_version != null ? `v${m.rules_version}` : "—"),
      h("td", {class: ["mono", m.version_differs && "differs"], title: versionText(m)},
        m.version || h("span", {class: "muted"}, m.reach === "never_heard" ? "—" : "unknown"),
        m.version_differs ? h("span", {class: "neq"}, " ≠") : null),
      h("td", {class: "mono", title: m.state || null}, m.state ? m.state.replace(/^(.{8})[^@]*/, "$1") : "—",
        m.state_differs ? h("span", {class: "neq"}, " ≠") : null),
      h("td", {}, m.reach === "hub" ? "—" : m.heard_ms_ago != null ? `${duration(m.heard_ms_ago)} ago` : "never"));
  });
  return h("div", {class: "table-wrap"}, h("table", {class: "table"},
    h("thead", {}, h("tr", {},
      ["Id", "Name", "Role", "Votes", "Address", "Users", "Reach", "Links", "Rules", "Version", "State", "Last heard"]
        .map((c, i) => h("th", {scope: "col", class: [0, 3, 5, 7].includes(i) && "num"}, c)))),
    h("tbody", {}, rows)));
}

export function linksTable(map, now, selection, onSelect) {
  const links = [...map.links].sort((x, y) => order(x) - order(y) || linkKey(x).localeCompare(linkKey(y)));
  const rows = links.map(l => {
    const key = linkKey(l);
    const selected = selection && selection.kind === "link" && selection.key === key;
    const reasons = [l.a, l.b].flatMap(e => e.reasons.map(r => `${e.name}: ${r.text}`)).join(" · ");
    return h("tr", {class: ["clickable", selected && "selected"], onclick: () => onSelect({kind: "link", key})},
      h("td", {class: "name"}, `${l.a.name} ↔ ${l.b.name}`),
      h("td", {}, statusBadge(l)),
      h("td", {}, l.configured ? "yes" : h("span", {class: "badge asym"}, "no")),
      h("td", {}, l.since_exact ? duration(now - l.since_ms) : `≥ ${duration(now - l.since_ms)}`),
      h("td", {class: "wrap"}, reasons || h("span", {class: "muted"}, "—")));
  });
  return h("div", {class: "table-wrap"}, h("table", {class: "table"},
    h("thead", {}, h("tr", {}, ["Link", "State", "Configured", "For", "Reasons"].map(c => h("th", {scope: "col"}, c)))),
    h("tbody", {}, rows)));
}
