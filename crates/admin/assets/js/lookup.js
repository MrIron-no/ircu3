// The diagnostics page's lookups: users by nick or nick!user@host mask, channels by name or mask, and one channel
// with its members. Nothing is fetched until something is typed; each answer is one page and "More" fetches the next,
// so a network of any size costs a page at a time.

import * as api from "./api.js";
import {h, mount, duration, dateTime, plural} from "./dom.js";

const DEBOUNCE_MS = 250;
/** Results per page of a search; a channel's members come 100 at a time. */
const PAGE = 25;
const MEMBERS_PAGE = 100;

/** The mask to send for what was typed: as typed when it has a wildcard, else a prefix search (`text*`). */
export function searchMask(text) {
  const t = text.trim();
  if (!t) return "";
  return /[*?]/.test(t) ? t : `${t}*`;
}

const serverOf = u => u.server_name || `#${u.server}`;
const userAtHost = (u, host) => `${u.user}@${host}`;

function table(cols, rows) {
  return h("div", {class: "table-wrap"}, h("table", {class: "table"},
    h("thead", {}, h("tr", {}, cols.map(c => h("th", {scope: "col"}, c)))),
    h("tbody", {}, rows)));
}

function kv(pairs) {
  return h("dl", {class: "kv"}, pairs.filter(([, v]) => v != null && v !== "" && v !== false)
    .map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}

function card(title, sub, ...body) {
  return h("section", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, title), sub ? h("span", {class: "card-sub"}, sub) : null),
    h("div", {class: "card-body"}, body));
}

/** One search box with its results: the typed mask, the rows so far, the next cursor. */
class Search {
  constructor({id, label, placeholder, fetch, render}) {
    this.fetch = fetch;
    this.render = render;
    this.seq = 0;
    this.timer = 0;
    this.mask = "";
    this.rows = [];
    this.next = null;
    this.error = "";
    this.loading = false;
    this.input = h("input", {id, type: "search", placeholder, autocomplete: "off", spellcheck: "false",
      oninput: () => this.typed()});
    this.out = h("div", {class: "lookup-results"});
    this.el = [h("label", {class: "field", for: id}, label, this.input), this.out];
  }

  typed() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.run(searchMask(this.input.value)), DEBOUNCE_MS);
  }

  /** Looks up `mask` from the start ("" clears). */
  async run(mask) {
    clearTimeout(this.timer);
    const seq = ++this.seq;
    this.mask = mask;
    this.rows = [];
    this.next = null;
    this.error = "";
    if (!mask) {
      this.loading = false;
      this.show();
      return;
    }
    this.loading = true;
    this.show();
    await this.page(seq, null);
  }

  async more() {
    if (!this.next || this.loading) return;
    this.loading = true;
    this.show();
    await this.page(this.seq, this.next);
  }

  async page(seq, cursor) {
    try {
      const page = await this.fetch(this.mask, cursor);
      if (seq !== this.seq) return;
      this.rows = this.rows.concat(page.rows);
      this.next = page.next || null;
      this.error = "";
    } catch (e) {
      if (seq !== this.seq) return;
      if (e.status === 401) return this.lost();
      this.error = e.status === 429 ? "Too many lookups at once; wait a moment and try again." : e.message;
    }
    this.loading = false;
    this.show();
  }

  show() {
    if (!this.mask) {
      mount(this.out);
      return;
    }
    const status = this.loading ? "Looking up…"
      : this.rows.length ? `${this.rows.length}${this.next ? "+" : ""} found for ${this.mask}`
        : this.next ? `None yet for ${this.mask}: the hub stops after a slice of the network; More looks further.`
          : `Nothing matches ${this.mask}.`;
    mount(this.out,
      this.error ? h("p", {class: "form-error", role: "alert"}, this.error) : null,
      h("p", {class: "muted small", role: "status"}, status),
      this.rows.length ? this.render(this.rows) : null,
      this.next ? h("div", {class: "row"}, h("button", {type: "button", class: "btn", disabled: this.loading,
        onclick: () => this.more()}, "More")) : null);
  }
}

/** The lookup cards: user search, channel search, and the details of what was clicked. `env.lost` is called when the
 *  session has ended. */
export function lookupPanel(env) {
  let selected = null; // {kind: "user"|"channel", key}
  const detail = h("div", {class: "lookup-detail"});

  const users = new Search({
    id: "lookup-user", label: "Nick or nick!user@host (* and ? are wildcards)", placeholder: "alice  or  *!*@*.example.org",
    fetch: async (q, cursor) => {
      const p = await api.lookupUsers(q, cursor, PAGE);
      return {rows: p.users, next: p.next};
    },
    // Admins also get the real host and IP, under the shown one.
    render: rows => table(["Nick", "User@host", "Account", "Server"],
      rows.map(u => h("tr", {class: ["clickable", selected && selected.kind === "user" && selected.key === u.nick ? "selected" : ""],
        tabindex: "0", onclick: () => showUser(u), onkeydown: e => { if (e.key === "Enter") showUser(u); }},
      h("td", {class: "name"}, u.nick),
      h("td", {class: "wrap"}, h("span", {class: "mono"}, userAtHost(u, u.host)),
        "real_host" in u && (u.real_host !== u.host || u.ip)
          ? h("div", {class: "mono muted small"}, [u.real_host !== u.host ? u.real_host : "", u.ip].filter(Boolean).join(" · "))
          : null),
      h("td", {}, u.account ? h("span", {class: "badge up"}, u.account) : ""),
      h("td", {class: "wrap"}, serverOf(u))))),
  });

  const channels = new Search({
    id: "lookup-channel", label: "Channel name or mask", placeholder: "#ircu3  or  #*help*",
    fetch: async (q, cursor) => {
      const p = await api.lookupChannels(q, cursor, PAGE);
      return {rows: p.channels, next: p.next};
    },
    render: rows => table(["Channel", "Users", "Ops", "Modes", "Topic"],
      rows.map(c => h("tr", {class: ["clickable", selected && selected.kind === "channel" && selected.key === c.name ? "selected" : ""],
        tabindex: "0", onclick: () => showChannel(c.name), onkeydown: e => { if (e.key === "Enter") showChannel(c.name); }},
      h("td", {class: "name"}, c.name),
      h("td", {class: "num"}, c.members),
      h("td", {class: "num"}, c.ops),
      h("td", {class: "mono"}, c.modes),
      h("td", {class: "wrap"}, c.topic ? c.topic.text : "")))),
  });
  users.lost = channels.lost = env.lost;

  const rerender = () => { users.show(); channels.show(); };

  function showUser(u) {
    selected = {kind: "user", key: u.nick};
    rerender();
    const now = Date.now();
    const chans = u.channels.first.map((name, i) => [i ? ", " : "",
      h("a", {href: "#diagnostics", onclick: e => { e.preventDefault(); showChannel(name); }}, name)]);
    const more = u.channels.count > u.channels.first.length ? ` and ${u.channels.count - u.channels.first.length} more` : "";
    const hydra = u.hydra ? `generation ${u.hydra.generation}${u.hydra.standbys.length
      ? `, standbys on ${u.hydra.standbys.map(id => `#${id}`).join(", ")}` : ", no standby"}` : "";
    mount(detail, card(u.nick, `${userAtHost(u, u.host)} on ${serverOf(u)}`, kv([
      ["Nick", u.nick],
      ["User", u.user],
      ["Host", u.host],
      ["Real host", u.real_host],
      ["IP", u.ip],
      ["Real name", u.realname],
      ["Account", u.account],
      ["Server", serverOf(u)],
      ["Modes", h("span", {class: "mono"}, u.umodes)],
      ["Operator", u.oper ? "yes" : ""],
      ["Connected", u.connected_ms ? `${dateTime(u.connected_ms)} (${duration(now - u.connected_ms)} ago)` : "unknown"],
      ["Away", u.away],
      ["Channels", u.channels.count ? [plural(u.channels.count, "channel"), ": ", chans, more] : "none"],
      ["Hydra", hydra],
    ])));
    reveal();
  }

  /** Brings the details into view (they sit below both result lists). */
  function reveal() {
    detail.scrollIntoView({block: "nearest", behavior: "smooth"});
  }

  async function showChannel(name) {
    selected = {kind: "channel", key: name};
    rerender();
    const members = [];
    let next = null;
    let info = null;
    const render = (error) => {
      const c = info.channel;
      mount(detail, card(c.name, `${plural(c.members, "user")} · ${c.ops} ${c.ops === 1 ? "op" : "ops"}`,
        kv([
          ["Modes", h("span", {class: "mono"}, c.modes)],
          ["Created", `${dateTime(c.created_ms)} (TS ${c.ts})`],
          ["Topic", c.topic ? c.topic.text : "none"],
          ["Topic by", c.topic ? `${c.topic.set_by} at ${dateTime(c.topic.set_at_ms)}` : ""],
          ["Voiced", c.voices || ""],
          ["Bans", c.bans || ""],
        ]),
        h("h3", {class: "muted"}, "Members"),
        error ? h("p", {class: "form-error", role: "alert"}, error) : null,
        members.length ? table(["Nick", "User@host", "Account"], members.map(m => h("tr", {class: "clickable", tabindex: "0",
          onclick: () => openUser(m.nick), onkeydown: e => { if (e.key === "Enter") openUser(m.nick); }},
        h("td", {class: "name"}, h("span", {class: "mono"}, m.prefixes), m.nick, m.delayed ? h("span", {class: "muted"}, " (hidden join)") : null),
        h("td", {class: "mono"}, userAtHost(m, m.host)),
        h("td", {}, m.account ? h("span", {class: "badge up"}, m.account) : ""))))
          : h("p", {class: "muted"}, "No members."),
        next ? h("div", {class: "row"}, h("button", {type: "button", class: "btn", onclick: load}, "More")) : null));
    };
    async function load() {
      try {
        const p = await api.lookupChannel(name, next, MEMBERS_PAGE);
        if (!selected || selected.key !== name) return;
        const first = !info;
        info = p;
        members.push(...p.members);
        next = p.next || null;
        render();
        if (first) reveal();
      } catch (e) {
        if (e.status === 401) return env.lost();
        if (!info) mount(detail, card(name, "", h("p", {class: "form-error", role: "alert"},
          e.status === 404 ? "No such channel (any more)." : e.message)));
        else render(e.message);
      }
    }
    mount(detail, card(name, "", h("p", {class: "muted"}, "Looking up…")));
    await load();
  }

  /** A member clicked in a channel: that user's details, by exact nick. */
  async function openUser(nick) {
    try {
      const p = await api.lookupUsers(nick);
      const u = p.users.find(x => x.nick.toLowerCase() === nick.toLowerCase());
      if (u) showUser(u);
      else mount(detail, card(nick, "", h("p", {class: "muted"}, "Not on the network any more.")));
    } catch (e) {
      if (e.status === 401) return env.lost();
      mount(detail, card(nick, "", h("p", {class: "form-error", role: "alert"}, e.message)));
    }
  }

  return h("div", {class: "page-stack"},
    h("div", {class: "grid-2"},
      card("Users", "a page at a time", users.el),
      card("Channels", "a page at a time", channels.el)),
    detail);
}
