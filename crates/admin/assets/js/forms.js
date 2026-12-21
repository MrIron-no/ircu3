// The config editor's section views: the entry tables of keyed sections (members, links, operator classes, service
// grants, registration checks) and the forms of every section. Forms edit the section's network.toml table as JSON;
// ircu3-admin checks every change with the parser of `ircd network sign`, so the browser validates nothing itself: a
// form asks the server to check its edit (as you type, and with Check) and shows what it would change or why not.
// List fields are sent as the text typed or pasted; the server reads it leniently (one per line, comma- or
// whitespace-separated, or a TOML array) and the check shows the list it read.

import {h, icon, mount, plural} from "./dom.js";
import {tomlBlock, changeList, warningList} from "./diffview.js";
import {linkGraph, linkKey} from "./linkgraph.js";

/** The entries of a keyed section of a network.toml document, as [key, value] pairs. */
export function entriesOf(doc, kind) {
  if (!doc) return [];
  switch (kind) {
    case "member": return (doc.member || []).map(v => [String(v.id), v]);
    case "link": return (doc.link || []).map(v => [linkKey(v.a, v.b), v]);
    case "service": return (doc.service || []).map(v => [v.member, v]);
    case "check": return ((doc.registration || {}).check || []).map(v => [v.name, v]);
    case "oper_class": return Object.entries(doc.oper_class || {}).map(([k, v]) => [k, {name: k, ...v}]);
    default: return [];
  }
}

const memberNames = doc => entriesOf(doc, "member").map(([, m]) => m.name);

// ---- field specs ----

const ROLES = ["hub", "leaf", "service", "gateway"];

/** Per section: the fields in form order, with labels, input types and help. Fields not listed are shown after
 *  these, with a type taken from their value. */
const SPECS = {
  member: [
    {name: "name", label: "Name", type: "text", help: "The server name, as in its node.toml."},
    {name: "id", label: "Id", type: "number", help: "The numeric server id, unique in the network."},
    {name: "role", label: "Role", type: "select", options: ROLES},
    {name: "votes", label: "Votes", type: "number", help: "Majority vote weight (service and gateway members: 0)."},
    {name: "address", label: "Mesh address", type: "text", optional: true, help: "host:port its peers dial; empty for a member that only dials out."},
    {name: "client_address", label: "Client address", type: "text", optional: true, help: "The public client address Hydra may suggest; optional."},
    {name: "cert_sha256", label: "Certificate pins", type: "list", help: "SHA-256 of the certificate, one per line (ircd pin on the new server)."},
    {name: "key_sha256", label: "Key pins", type: "list", help: "SHA-256 of the public key, one per line: survives a certificate renewal."},
  ],
  service: [
    {name: "member", label: "Member", type: "member"},
    {name: "scopes", label: "Scopes", type: "list", help: "One per line, e.g. pseudo, account.set."},
    {name: "nicks", label: "Nicks", type: "list", help: "Nick globs its pseudo-users may take, one per line."},
    {name: "max_pseudo_users", label: "Max pseudo-users", type: "number"},
    {name: "umodes", label: "User modes", type: "text", optional: true},
    {name: "gline_max_ms", label: "Longest G-line (ms)", type: "number", help: "0: IRCu's 7 days."},
    {name: "oper_classes", label: "Operator classes", type: "list", help: "The classes user.opmode may grant; the first is the default."},
  ],
  registration: [
    {name: "name", label: "Name", type: "text"},
    {name: "server", label: "Server", type: "member"},
    {name: "kind", label: "Kind", type: "select", options: ["dronecheck", "verify", "custom"]},
    {name: "query", label: "Query template", type: "text", optional: true, help: "Only for kind custom."},
    {name: "hold", label: "Hold", type: "select", options: ["soft", "hard"]},
    {name: "timeout_ms", label: "Timeout (ms)", type: "number"},
    {name: "wait_for_sasl", label: "Wait for SASL", type: "bool"},
    {name: "on_unreachable", label: "When unreachable", type: "select", options: ["accept", "reject"]},
  ],
  features: [
    {name: "ban_exceptions", label: "Ban exceptions", type: "bool", help: "Channel mode +e (EXCEPTS=e); off, +e is an unknown mode."},
    {name: "setname", label: "SETNAME", type: "bool", help: "IRCv3 setname: the capability and the SETNAME command."},
    {name: "bot_mode", label: "Bot mode", type: "bool", help: "IRCv3 bot mode: user mode +B, BOT=B and 335 in WHOIS."},
    {name: "monitor", label: "MONITOR", type: "bool", help: "IRCv3 MONITOR: the command and its 730-734 notifications."},
    {name: "standard_replies", label: "Standard replies", type: "bool", help: "IRCv3 standard-replies: the capability is offered."},
    {name: "sts", label: "STS", type: "bool", help: "IRCv3 sts: offered by servers whose node config has an [sts] policy."},
    {name: "opmode", label: "OPMODE", type: "bool", help: "The operator command OPMODE, as in IRCu; off, it answers 421."},
  ],
  settings: [
    {name: "host_hiding", label: "Host hiding", type: "bool", help: "IRCu HOST_HIDING."},
    {name: "hidden_host", label: "Hidden host", type: "text", help: "IRCu HIDDEN_HOST."},
    {name: "hidden_ip", label: "Hidden IP", type: "text", help: "IRCu HIDDEN_IP."},
  ],
  limits: [{name: "nicklen", label: "Nick length", type: "number", help: "IRCu NICKLEN, 1 to 15."}],
  quorum: [
    {name: "suspend_ms", label: "Suspend after (ms)", type: "number", help: "A member unheard this long stops counting towards the vote total."},
    {name: "floor_votes", label: "Floor votes", type: "number", help: "The vote total never drops below this."},
  ],
  p10: [
    {name: "name", label: "P10 server name", type: "text"},
    {name: "numeric", label: "Numeric", type: "number"},
    {name: "description", label: "Description", type: "text"},
    {name: "gateway", label: "Gateway member", type: "member"},
    {name: "oper_class", label: "Operator class", type: "text"},
    {name: "uworld", label: "U:lined servers", type: "list"},
    {name: "servers", label: "Allowed server masks", type: "list"},
    {name: "uplinks", label: "Uplinks", type: "list"},
    {name: "network_features", label: "Network features", type: "bool", help: "ircu2 FEATURE NETWORK_FEATURES; must match GNUWorld's NEW_IRCU_FEATURES."},
    {name: "network_time", label: "Network time", type: "bool", help: "ircu2 FEATURE NETWORK_TIME; only with network_features."},
  ],
  sline: [
    {name: "hold_timeout", label: "Hold timeout (s)", type: "number"},
    {name: "hold_timeout_block", label: "Block on timeout", type: "bool"},
  ],
  jupe: [{name: "nick", label: "Juped nicks", type: "list", rows: 12,
    help: "Nicks no client may take, at most 64 of up to 15 characters. One per line, comma-separated, or paste a TOML array, the [jupe] table or ircu2's Jupe block."}],
  network: [
    {name: "name", label: "Network name", type: "text", help: "Changing it makes every member refuse the config."},
    {name: "casemapping", label: "Case mapping", type: "readonly"},
  ],
};

/** New entries and newly set tables start from these. */
export const TEMPLATES = {
  member: doc => ({name: "", id: Math.max(0, ...entriesOf(doc, "member").map(([, m]) => m.id)) + 1, role: "leaf", votes: 0, address: "", client_address: "", cert_sha256: [], key_sha256: []}),
  service: () => ({member: "", scopes: [], nicks: [], max_pseudo_users: 4, umodes: "", gline_max_ms: 0, oper_classes: []}),
  registration: () => ({name: "", server: "", kind: "dronecheck", query: "", hold: "soft", timeout_ms: 5000, wait_for_sasl: true, on_unreachable: "accept"}),
  oper_class: () => ({name: "", privs: [], scope: "network"}),
  link: () => ({a: "", b: ""}),
  p10: () => ({name: "", numeric: 0, description: "", gateway: "", oper_class: "oper", uworld: [], servers: [], uplinks: []}),
  sline: () => ({hold_timeout: 60, hold_timeout_block: true}),
  jupe: () => ({nick: []}),
};

const label = name => name.replace(/_/g, " ").replace(/^./, c => c.toUpperCase());

function inferType(v) {
  if (typeof v === "boolean") return "bool";
  if (typeof v === "number") return "number";
  if (typeof v === "string") return "text";
  if (Array.isArray(v) && v.every(x => typeof x === "string")) return "list";
  return "json";
}

/** A form over `value` for the fields of `spec` (and any others in `value`): the element and read(). */
function fieldsForm(sectionKey, value, doc) {
  const spec = SPECS[sectionKey] || [];
  const fields = spec.slice();
  for (const k of Object.keys(value)) {
    if (!fields.some(f => f.name === k)) fields.push({name: k, label: label(k), type: inferType(value[k]), inferred: true});
  }
  const inputs = [];
  const rows = fields.map(f => {
    const id = `f-${sectionKey}-${f.name}`;
    let v = value[f.name];
    let input;
    switch (f.type) {
      case "bool":
        input = h("input", {id, type: "checkbox"});
        input.checked = !!v;
        break;
      case "number":
        input = h("input", {id, type: "number", step: "1", inputmode: "numeric"});
        input.value = v === undefined || v === null ? "" : String(v);
        break;
      case "select":
        input = h("select", {id}, f.options.map(o => h("option", {value: o}, o)));
        input.value = v ?? f.options[0];
        break;
      case "member": {
        const names = memberNames(doc);
        input = h("select", {id}, h("option", {value: ""}, "choose a member"), names.map(n => h("option", {value: n}, n)));
        if (v && !names.includes(v)) input.append(h("option", {value: v}, `${v} (not a member)`));
        input.value = v ?? "";
        break;
      }
      case "list": {
        const text = Array.isArray(v) ? v.join("\n") : v ?? "";
        const lines = text ? text.split("\n").length : 0;
        input = h("textarea", {id, class: "list-input", rows: Math.min(16, Math.max(f.rows || 5, lines + 1)), spellcheck: "false",
          autocomplete: "off", autocapitalize: "off", placeholder: "One per line, comma-separated, or a TOML array"});
        input.value = text;
        break;
      }
      case "json":
        input = h("textarea", {id, rows: 4, spellcheck: "false", class: "mono"});
        input.value = v === undefined ? "" : JSON.stringify(v, null, 2);
        break;
      case "readonly":
        input = h("input", {id, value: v ?? "", readonly: true, disabled: true});
        break;
      default:
        input = h("input", {id, type: "text", spellcheck: "false", autocomplete: "off"});
        input.value = v ?? "";
    }
    inputs.push([f, input]);
    // A switch reads as its label and its network.toml key beside the box, with the help underneath.
    if (f.type === "bool") {
      return h("label", {class: "field check", for: id}, input,
        h("span", {class: "check-text"},
          h("span", {class: "check-name"}, f.label, h("code", {class: "check-key"}, f.name)),
          f.help ? h("small", {class: "muted"}, f.help) : null));
    }
    const wide = f.type === "list" || f.type === "json";
    return h("label", {class: ["field", wide ? "wide" : ""], for: id}, h("span", {}, f.label), input,
      f.help ? h("small", {class: "muted"}, f.help) : null);
  });
  const read = () => {
    const out = {};
    for (const [f, input] of inputs) {
      switch (f.type) {
        case "bool": out[f.name] = input.checked; break;
        case "number": {
          const t = input.value.trim();
          if (t === "") { out[f.name] = null; break; }
          const n = Number(t);
          if (!Number.isInteger(n)) throw new Error(`${f.label}: a whole number`);
          out[f.name] = n;
          break;
        }
        // Lists of the known fields go as text, read by the server; any other one line by line.
        case "list": out[f.name] = f.inferred ? input.value.split("\n").map(s => s.trim()).filter(Boolean) : input.value; break;
        case "json":
          try { out[f.name] = input.value.trim() === "" ? null : JSON.parse(input.value); }
          catch (e) { throw new Error(`${f.label}: not JSON`); }
          break;
        case "readonly": out[f.name] = value[f.name]; break;
        default: {
          const t = input.value.trim();
          out[f.name] = t === "" && f.optional ? null : t;
        }
      }
    }
    return out;
  };
  const lists = fields.filter(f => f.type === "list").map(f => [f.name, f.label]);
  return {el: h("div", {class: "form-grid"}, rows), read, lists};
}

/** The operator class form: name, scope (network or member names), privileges as a grid of checkboxes. */
function operClassForm(value, doc, privileges) {
  const name = h("input", {type: "text", value: value.name || "", spellcheck: "false", autocomplete: "off", id: "f-oc-name"});
  const servers = Array.isArray(value.scope) ? value.scope : [];
  const network = h("input", {type: "radio", name: "oc-scope", value: "network"});
  const some = h("input", {type: "radio", name: "oc-scope", value: "servers"});
  network.checked = !Array.isArray(value.scope);
  some.checked = Array.isArray(value.scope);
  const memberChecks = memberNames(doc).map(n => {
    const c = h("input", {type: "checkbox", value: n});
    c.checked = servers.includes(n);
    c.addEventListener("change", () => { if (c.checked) some.checked = true; });
    return h("label", {class: "check"}, c, h("span", {}, n));
  });
  const held = new Set((value.privs || []).map(p => p.toLowerCase()));
  const privChecks = privileges.map(p => {
    const c = h("input", {type: "checkbox", value: p});
    c.checked = held.has(p);
    return h("label", {class: "check priv"}, c, h("span", {class: "mono"}, p));
  });
  const all = h("button", {class: "btn btn-sm", type: "button", onclick: () => privChecks.forEach(l => { l.querySelector("input").checked = true; })}, "All");
  const none = h("button", {class: "btn btn-sm", type: "button", onclick: () => privChecks.forEach(l => { l.querySelector("input").checked = false; })}, "None");
  const el = h("div", {class: "form-grid"},
    h("label", {class: "field", for: "f-oc-name"}, h("span", {}, "Class name"), name, h("small", {class: "muted"}, "a-z, 0-9, _ and -, up to 32.")),
    h("div", {class: "field wide"}, h("span", {}, "Scope"),
      h("div", {class: "choice-row"}, h("label", {class: "check"}, network, h("span", {}, "The whole network")),
        h("label", {class: "check"}, some, h("span", {}, "Only these servers:"))),
      h("div", {class: "check-grid"}, memberChecks)),
    h("div", {class: "field wide"}, h("div", {class: "row"}, h("span", {}, "Privileges"), h("span", {class: "spacer"}), all, none),
      h("div", {class: "check-grid privs"}, privChecks)));
  const read = () => ({
    name: name.value.trim(),
    privs: privChecks.map(l => l.querySelector("input")).filter(c => c.checked).map(c => c.value),
    scope: network.checked ? "network" : memberChecks.map(l => l.querySelector("input")).filter(c => c.checked).map(c => c.value),
  });
  return {el, read, lists: []};
}

// ---- tables ----

const STATUS_BADGE = {added: "up", removed: "broken", changed: "asym", unchanged: "plain"};

function statusBadge(st) {
  return h("span", {class: `badge ${STATUS_BADGE[st] || "plain"}`}, st || "unchanged");
}

const COLUMNS = {
  member: [["Id", m => m.id, "num"], ["Name", m => m.name, "name"], ["Role", m => m.role], ["Votes", m => m.votes, "num"],
    ["Address", m => m.address || "—", "mono"], ["Pins", m => [].concat(m.cert_sha256 || [], m.key_sha256 || []).length, "num"]],
  link: [["Link", l => `${l.a} ~ ${l.b}`, "name"]],
  oper_class: [["Class", c => c.name, "name"], ["Scope", c => Array.isArray(c.scope) ? c.scope.join(", ") : c.scope],
    ["Privileges", c => `${(c.privs || []).length}`, "num"]],
  service: [["Member", g => g.member, "name"], ["Scopes", g => (g.scopes || []).join(", "), "wrap"],
    ["Nicks", g => (g.nicks || []).join(", "), "wrap"], ["Pseudo-users", g => g.max_pseudo_users, "num"]],
  check: [["Name", c => c.name, "name"], ["Server", c => c.server], ["Kind", c => c.kind], ["Hold", c => c.hold],
    ["Timeout", c => c.timeout_ms != null ? `${c.timeout_ms} ms` : "", "num"]],
};

/** Rows of a keyed section: the draft's entries and, marked removed, the base's entries the draft dropped. */
function rowsOf(ctx, kind) {
  const cur = entriesOf(ctx.doc, kind);
  const base = entriesOf(ctx.baseDoc, kind);
  const st = (ctx.status && ctx.status.entries) || {};
  const rows = cur.map(([k, v]) => ({key: k, value: v, status: st[k] || "unchanged"}));
  for (const [k, v] of base) if (!cur.some(([c]) => c === k)) rows.push({key: k, value: v, status: "removed"});
  return rows;
}

function entryTable(ctx, kind, sectionKey) {
  const rows = rowsOf(ctx, kind);
  const cols = COLUMNS[kind];
  if (!rows.length) return h("p", {class: "muted"}, "None.");
  return h("div", {class: "table-wrap"}, h("table", {class: "table entries"},
    h("thead", {}, h("tr", {}, cols.map(([c, , cls]) => h("th", {scope: "col", class: cls === "num" ? "num" : ""}, c)),
      ctx.draft ? h("th", {scope: "col"}, "Change") : null, ctx.editable ? h("th", {scope: "col", class: "actions"}, "") : null)),
    h("tbody", {}, rows.map(r => h("tr", {class: r.status === "removed" ? "off removed" : ""},
      cols.map(([, f, cls]) => h("td", {class: cls || ""}, String(f(r.value) ?? ""))),
      ctx.draft ? h("td", {}, statusBadge(r.status)) : null,
      ctx.editable ? h("td", {class: "actions"}, rowActions(ctx, sectionKey, kind, r)) : null)))));
}

function rowActions(ctx, sectionKey, kind, r) {
  const out = [];
  if (r.status !== "removed" && kind !== "link") {
    out.push(h("button", {class: "btn btn-sm", type: "button", onclick: () => ctx.openForm({section: sectionKey, key: r.key, value: structuredClone(r.value)})}, "Edit"));
  }
  if (r.status !== "removed") {
    out.push(h("button", {class: "btn btn-sm btn-danger-ghost", type: "button", onclick: () => ctx.edit({op: "remove", section: sectionKey, key: r.key})}, "Remove"));
  }
  if (r.status !== "unchanged") {
    out.push(h("button", {class: "btn btn-sm btn-ghost", type: "button", title: "Back to the base config's entry",
      onclick: () => ctx.edit({op: "revert", section: sectionKey, key: r.key})}, r.status === "removed" ? "Restore" : "Undo"));
  }
  return h("div", {class: "row-actions"}, out);
}

// ---- forms ----

/** The open form (`ctx.form`: {section, key, value, error, links}) for `sectionKey`. */
function openFormView(ctx, section) {
  const f = ctx.form;
  const kind = section.keyed;
  const isNew = kind && f.key == null;
  let body;
  if (section.key === "oper_class") body = operClassForm(f.value, ctx.doc, ctx.privileges);
  else body = fieldsForm(section.key, f.value, ctx.doc);
  // A new member may be linked at once.
  let linkChecks = [];
  if (section.key === "member" && isNew) {
    linkChecks = memberNames(ctx.doc).map(n => {
      const c = h("input", {type: "checkbox", value: n});
      c.checked = (f.links || []).includes(n);
      return h("label", {class: "check"}, c, h("span", {}, n));
    });
  }
  const error = h("p", {class: "form-error", role: "alert", hidden: !f.error}, f.error || "");
  const preview = h("div", {class: "form-check", "aria-live": "polite"});
  const edit = () => {
    const value = body.read();
    return {value, edit: kind ? {op: "put", section: section.key, key: f.key ?? null, value} : {op: "set", section: section.key, value}};
  };

  // The server's check of the edit, shown below the fields. Answers to older checks are dropped.
  let seq = 0;
  const check = async () => {
    const mine = ++seq;
    let answer;
    try {
      answer = {ok: await ctx.check(edit().edit)};
    } catch (e) {
      if (e.status === 401) return ctx.lost();
      answer = {error: e.message};
    }
    if (mine !== seq) return;
    error.hidden = true;
    mount(preview, checkView(answer, body.lists));
  };
  let timer = null;
  const later = () => { clearTimeout(timer); timer = setTimeout(check, 500); };
  const stop = () => { clearTimeout(timer); seq++; };

  const save = async ev => {
    ev.preventDefault();
    stop();
    let built;
    try {
      built = edit();
    } catch (e) {
      ctx.openForm({...f, error: e.message});
      ctx.toast(e.message, "bad");
      return;
    }
    const {value} = built;
    const links = linkChecks.map(l => l.querySelector("input")).filter(c => c.checked).map(c => c.value);
    const err = await ctx.edit(built.edit, {quiet: true});
    if (err) {
      ctx.openForm({...f, value: {...f.value, ...value}, links, error: err});
      return;
    }
    for (const other of links) {
      const e = await ctx.edit({op: "put", section: "link", value: {a: value.name, b: other}}, {quiet: true});
      if (e) {
        ctx.openForm(null);
        ctx.notify(`Member added; link to ${other} refused: ${e}`, true);
        return;
      }
    }
    ctx.openForm(null);
  };
  const title = kind
    ? (isNew ? `Add ${section.key === "member" ? "a member" : section.key === "oper_class" ? "an operator class" : section.key === "service" ? "a service grant" : "a registration check"}` : `Edit ${f.key}`)
    : `Edit ${section.title}`;
  return h("form", {class: "edit-form", onsubmit: save, oninput: later, onchange: later},
    h("div", {class: "edit-form-head"}, h("h3", {}, title)),
    body.el,
    linkChecks.length ? h("div", {class: "field wide"}, h("span", {}, "Links to"), h("div", {class: "check-grid"}, linkChecks)) : null,
    preview,
    error,
    h("div", {class: "form-actions"},
      h("button", {class: "btn btn-primary", type: "submit"}, kind && isNew ? "Add to draft" : "Save to draft"),
      h("button", {class: "btn", type: "button", onclick: () => { clearTimeout(timer); check(); }}, "Check"),
      h("button", {class: "btn", type: "button", onclick: () => { stop(); ctx.openForm(null); }}, "Cancel")));
}

/** What the server's check of a form's edit says: the lists as it read them, notes, what a signature would refuse and
 *  the changes to the draft; or why it refuses the edit. */
function checkView(answer, lists) {
  if (answer.error) {
    return h("div", {class: "paste-result bad"}, h("b", {}, "Refused: "), answer.error);
  }
  const r = answer.ok;
  const value = r.value || {};
  return h("div", {class: "paste-result"},
    h("b", {}, r.changed ? `Checked: ${r.label}.` : "Checked: no change to the draft."),
    lists.filter(([name]) => Array.isArray(value[name])).map(([name, title]) => h("div", {class: "list-read"},
      h("span", {class: "muted"}, `${title}, as read: ${plural(value[name].length, "entry", "entries")}`),
      value[name].length ? h("div", {class: "chip-list"}, value[name].map(x => h("span", {class: "chip chip-mono"}, x))) : null)),
    r.notes && r.notes.length ? h("ul", {class: "paste-items"}, r.notes.map(n => h("li", {}, n))) : null,
    r.problems.length ? h("div", {class: "alert bad"}, icon("alert"), h("div", {class: "alert-body"},
      "After this edit, ircd network sign would refuse the draft: ", r.problems.join("; "))) : null,
    warningList(r.diff),
    r.changed ? h("details", {}, h("summary", {}, "Field-by-field"), changeList(r.diff, {empty: "No change to the draft."})) : null);
}

/** A plain section, as a list of elements: its current values as a read-only summary, with Edit (or Set up, when
 *  absent), or its open form. */
function plainSection(ctx, section) {
  const v = ctx.doc ? ctx.doc[section.key] : undefined;
  const optional = ["p10", "sline", "jupe"].includes(section.key);
  const out = [];
  // In a list: the caller spreads it, and a <form> element spread would give its controls, not the form.
  if (ctx.form && ctx.form.section === section.key) return [openFormView(ctx, section)];
  if (v === undefined) {
    out.push(h("div", {class: "empty-state"}, h("b", {}, "Not set"),
      h("span", {}, {p10: "No P10 border.", sline: "S-lines are disabled.", jupe: "No nick is juped."}[section.key] || "")));
    if (ctx.editable && optional) {
      out.push(h("div", {class: "form-actions"}, h("button", {class: "btn btn-primary", type: "button",
        onclick: () => ctx.openForm({section: section.key, key: null, value: TEMPLATES[section.key](ctx.doc)})}, icon("plus", "icon-sm"), `Set up [${section.key}]`)));
    }
    return out;
  }
  const spec = SPECS[section.key] || [];
  const keys = spec.map(f => f.name).filter(k => k in v).concat(Object.keys(v).filter(k => !spec.some(f => f.name === k)));
  out.push(h("dl", {class: "kv kv-wide"}, keys.map(k => {
    const f = spec.find(s => s.name === k);
    const val = v[k];
    const text = Array.isArray(val) ? (val.length ? val.join(", ") : "none") : typeof val === "boolean" ? (val ? "on" : "off") : String(val);
    return [h("dt", {}, f ? f.label : label(k)), h("dd", {class: typeof val === "boolean" ? (val ? "on" : "off") : ""}, text)];
  })));
  if (section.key === "network" && ctx.adminKey) {
    out.push(h("dl", {class: "kv kv-wide"}, h("dt", {}, "Admin key"),
      h("dd", {class: "mono"}, ctx.adminKey, h("small", {class: "muted block"}, "Read-only here: rotate the network admin key with the CLI."))));
  }
  if (ctx.editable) {
    out.push(h("div", {class: "form-actions"},
      h("button", {class: "btn btn-primary", type: "button", onclick: () => ctx.openForm({section: section.key, key: null, value: structuredClone(v)})}, icon("edit", "icon-sm"), "Edit"),
      ctx.status && ctx.status.changed ? h("button", {class: "btn btn-ghost", type: "button", onclick: () => ctx.edit({op: "revert", section: section.key})}, "Undo changes") : null,
      optional ? h("button", {class: "btn btn-danger-ghost", type: "button", onclick: () => ctx.edit({op: "set", section: section.key, value: null})}, `Remove [${section.key}]`) : null));
  }
  return out;
}

/** A keyed section: its table, an Add button or the open form; for links the drag-to-link graph too. */
function keyedSection(ctx, section) {
  const kind = section.keyed;
  const out = [];
  if (kind === "link") {
    out.push(linkGraph({
      members: entriesOf(ctx.doc, "member").map(([, m]) => m),
      rows: rowsOf(ctx, "link"),
      editable: ctx.editable,
      onPropose: (a, b) => ctx.edit({op: "put", section: "link", value: {a, b}}),
      onRemove: key => ctx.edit({op: "remove", section: "link", key}),
    }));
  }
  if (ctx.form && ctx.form.section === section.key) out.push(openFormView(ctx, section));
  else if (ctx.editable && kind !== "link") {
    out.push(h("div", {class: "form-actions"}, h("button", {class: "btn btn-primary", type: "button",
      onclick: () => ctx.openForm({section: section.key, key: null, value: TEMPLATES[section.key](ctx.doc)})},
      icon("plus", "icon-sm"), {member: "Add a member", oper_class: "Add an operator class", service: "Add a service grant", registration: "Add a registration check"}[section.key])));
  } else if (ctx.editable) {
    out.push(addLinkForm(ctx));
  }
  out.push(entryTable(ctx, kind, section.key));
  return out;
}

function addLinkForm(ctx) {
  const names = memberNames(ctx.doc);
  const a = h("select", {"aria-label": "First member"}, names.map(n => h("option", {value: n}, n)));
  const b = h("select", {"aria-label": "Second member"}, names.map(n => h("option", {value: n}, n)));
  if (names.length > 1) b.value = names[1];
  return h("form", {class: "inline-form", onsubmit: ev => {
    ev.preventDefault();
    ctx.edit({op: "put", section: "link", value: {a: a.value, b: b.value}});
  }}, h("span", {class: "muted"}, "Add a link"), a, h("span", {class: "muted"}, "~"), b,
  h("button", {class: "btn btn-primary btn-sm", type: "submit"}, icon("link", "icon-sm"), "Add"));
}

/** The body of the tab for `section`. */
export function sectionView(ctx, section) {
  const text = ctx.toml && ctx.toml[section.key];
  return [
    ...(section.keyed ? keyedSection(ctx, section) : plainSection(ctx, section)),
    h("details", {class: "toml-details"}, h("summary", {}, `Show [${section.key}] as TOML`),
      text ? tomlBlock(text, {title: "network.toml"}) : h("p", {class: "muted"}, "Not in the config.")),
  ];
}
