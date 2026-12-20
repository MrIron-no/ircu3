// The History page: the signed config chain as the hub holds it, the diff between any two versions, each version as
// network.toml, and (for admins) any version loaded as a new draft.

import * as api from "./api.js";
import {h, icon, mount} from "./dom.js";
import {changeList, warningList, tomlBlock, short, versionTime} from "./diffview.js";

const st = {env: null, root: null, entries: null, from: null, to: null, diff: null, toml: null, error: null};

export function historyPage(root, env) {
  st.root = root;
  st.env = env;
  st.diff = null;
  st.toml = null;
  st.error = null;
  render();
  load();
}

async function load() {
  try {
    st.entries = (await api.chain()).entries;
    if (st.entries.length > 1) {
      st.to = st.entries[0].id;
      st.from = st.entries[1].id;
      await loadDiff();
    }
  } catch (e) {
    if (e.status === 401) return st.env.lost();
    st.error = e.message;
  }
  render();
}

async function loadDiff() {
  if (!st.from || !st.to || st.from === st.to) {
    st.diff = null;
    return;
  }
  try {
    st.diff = await api.chainDiff(st.from, st.to);
  } catch (e) {
    st.diff = {error: e.message};
  }
}

async function exportToml(entry) {
  try {
    st.toml = await api.chainToml(entry.id);
  } catch (e) {
    st.toml = {error: e.message, version: entry.version};
  }
  render();
}

async function loadAsDraft(entry) {
  try {
    await api.draftStart({from: entry.id});
    location.hash = "#/edit";
  } catch (e) {
    if (e.status === 401) return st.env.lost();
    const message = e.status === 409 && /discard/.test(e.message)
      ? "You have a draft with changes: discard it on the Edit config page first."
      : e.message;
    st.env.toast(message);
  }
}

function render() {
  const head = h("div", {class: "page-head"}, h("div", {}, h("h1", {}, "History"),
    h("p", {}, "The signed config chain the hub runs, newest first: compare any two versions, export one as network.toml, or load it as a draft to revert to it.")));
  if (st.error) return mount(st.root, head, h("p", {class: "form-error"}, st.error));
  if (!st.entries) return mount(st.root, head, h("p", {class: "muted"}, "Loading…"));
  if (!st.entries.length) {
    return mount(st.root, head, h("section", {class: "card placeholder"}, h("div", {class: "big"}, icon("clock")),
      h("h2", {}, "No signed config yet"), h("p", {}, "The chain starts with the network's first config, signed with ircd network sign.")));
  }
  const canEdit = st.env.session.can_edit;
  const radio = (name, id) => {
    const r = h("input", {type: "radio", name, value: id, "aria-label": `${name} ${short(id)}`, onchange: async () => {
      st[name] = id;
      await loadDiff();
      render();
    }});
    r.checked = st[name] === id;
    return r;
  };
  const rows = st.entries.map(e => h("tr", {class: e.head ? "selected" : ""},
    h("td", {class: "num mono"}, String(e.version)),
    h("td", {}, versionTime(e.version) || h("span", {class: "muted"}, e.kind === "merged" ? "merge" : "—")),
    h("td", {class: "mono"}, short(e.id), e.head ? h("span", {class: "badge accent"}, "running") : null),
    h("td", {}, h("span", {class: `badge ${e.kind === "merged" ? "asym" : "plain"}`}, e.kind)),
    h("td", {class: "mono"}, e.parents.length ? e.parents.map(short).join(", ") : h("span", {class: "muted"}, "first")),
    h("td", {class: "num"}, e.side.length ? String(e.side.length) : "—"),
    h("td", {class: "pick"}, radio("from", e.id)),
    h("td", {class: "pick"}, radio("to", e.id)),
    h("td", {class: "actions"}, h("div", {class: "row-actions"},
      h("button", {class: "btn btn-sm", type: "button", onclick: () => exportToml(e)}, "network.toml"),
      canEdit && !e.head ? h("button", {class: "btn btn-sm btn-ghost", type: "button", title: "A new draft with this version's config, to sign as the next version", onclick: () => loadAsDraft(e)}, "Load as draft") : null))));
  const versionOf = id => (st.entries.find(e => e.id === id) || {}).version;
  let diff;
  if (!st.diff) {
    diff = h("p", {class: "muted"}, st.entries.length > 1 ? "Pick two different versions in the From and To columns." : "Only one version so far.");
  } else if (st.diff.error) {
    diff = h("p", {class: "form-error"}, st.diff.error);
  } else {
    diff = [warningList(st.diff.diff), changeList(st.diff.diff, {empty: "The two configs are the same."})];
  }
  mount(st.root, head,
    h("section", {class: "card"}, h("div", {class: "card-body"}, h("div", {class: "table-wrap"}, h("table", {class: "table history"},
      h("thead", {}, h("tr", {}, ["Version", "Signed", "Entry", "Kind", "Parent", "Side", "From", "To", ""].map((c, i) =>
        h("th", {scope: "col", class: i === 0 || i === 5 ? "num" : i === 6 || i === 7 ? "pick" : ""}, c)))),
      h("tbody", {}, rows))))),
    h("div", {class: "grid-2"},
      h("section", {class: "card"},
        h("div", {class: "card-head"}, h("h2", {}, "Difference"),
          st.diff && !st.diff.error ? h("span", {class: "card-sub mono"}, `v${versionOf(st.from)} → v${versionOf(st.to)}`) : null),
        h("div", {class: "card-body"}, diff)),
      h("section", {class: "card"},
        h("div", {class: "card-head"}, h("h2", {}, "Export"), st.toml ? h("span", {class: "card-sub mono"}, `version ${st.toml.version}`) : null),
        h("div", {class: "card-body"}, !st.toml
          ? h("p", {class: "muted"}, "Choose network.toml on a version to see it as the file ircd network sign reads (comments are not kept).")
          : st.toml.error ? h("p", {class: "form-error"}, st.toml.error)
            : tomlBlock(st.toml.toml, {filename: `network-${st.toml.version}.toml`})))));
}
