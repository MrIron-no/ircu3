// The Edit config page: the user's draft of the network config, section by section, the free-text paste, and the
// review with Sign and apply. Every change goes to ircu3-admin, which keeps the draft, checks it with the CLI's
// parser and answers with the editor's new state; the page only renders it.

import * as api from "./api.js";
import {h, icon, mount, plural, dateTime} from "./dom.js";
import {sectionView} from "./forms.js";
import {changeList, warningList, tomlBlock, short} from "./diffview.js";

const st = {
  env: null,           // {session, lost(), toast(text, kind)}
  root: null,
  view: null,          // GET /api/network/editor
  review: null,        // GET /api/network/review
  tab: "member",
  form: null,          // the open form: {section, key, value, error, links}
  paste: {text: "", replace: false, preview: null, errors: null},
  result: null,        // the latest apply (or rebase) answer
  confirm: false,      // the danger warnings were read
  notice: null,        // {text, bad}
  busy: false,
  showFull: false,
};

/** Shows the page in `root`. */
export function editPage(root, env) {
  st.root = root;
  st.env = env;
  st.form = null;
  st.result = null;
  st.notice = null;
  mount(root, head("Edit config", "Loading the running config…"));
  load();
}

async function load() {
  try {
    st.view = await api.editor();
    st.review = st.view.draft ? await api.review() : null;
  } catch (e) {
    if (e.status === 401) return st.env.lost();
    fail(e.message);
  }
  render();
}

/** Shows `text` as the page's error notice and as a toast. */
function fail(text, {notice = true} = {}) {
  if (notice) st.notice = {text, bad: true};
  st.env.toast(text, "bad");
}

/** Takes an editor answer (or a rebase's {editor, conflicts}) as the new state. */
async function take(answer) {
  st.view = answer.editor || answer;
  st.review = null;
  if (st.view.draft) {
    try {
      st.review = await api.review();
    } catch (e) {
      st.env.toast(`The review could not be loaded: ${e.message}`, "bad");
    }
  }
  if (!st.view.draft || !st.review || !st.review.danger) st.confirm = false;
}

/** Runs one draft action; returns null, or the error message, which is shown as a toast and (unless `quiet`, when the
 *  caller shows it by its form) as the page's notice. */
async function act(call, {quiet = false} = {}) {
  st.busy = true;
  try {
    const answer = await call();
    await take(answer);
    st.notice = null;
    st.result = null;
    const done = (answer.editor || answer).edit;
    if (done) {
      st.env.toast(done.changed ? `Saved to the draft: ${done.label}` : `No change: the draft has this already (${done.label})`, done.changed ? "ok" : "info");
    }
    return null;
  } catch (e) {
    if (e.status === 401) { st.env.lost(); return e.message; }
    fail(e.message, {notice: !quiet});
    return e.message;
  } finally {
    st.busy = false;
    render();
  }
}

function head(title, sub, ...actions) {
  return h("div", {class: "page-head"}, h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null),
    h("div", {class: "spacer"}), h("div", {class: "head-actions"}, actions));
}

// ---- rendering ----

function render() {
  const v = st.view;
  if (!v) {
    mount(st.root, head("Edit config", null), st.notice ? alert("bad", st.notice.text) : null);
    return;
  }
  const d = v.draft;
  const sub = d
    ? `Draft from version ${d.base_version} (head ${short(d.base_head)}), started ${dateTime(d.started_ms)} · ${plural(d.change_count, "change")}`
    : v.running ? `The running config: version ${v.running.version}, head ${short(v.running.head)}` : "No signed config yet.";
  const actions = [];
  if (d && v.can_edit) {
    actions.push(h("button", {class: "btn", type: "button", disabled: !d.changes.length || st.busy, onclick: () => act(api.draftUndo)}, icon("reset", "icon-sm"), "Undo"));
    actions.push(h("button", {class: "btn btn-danger-ghost", type: "button", disabled: st.busy, onclick: () => {
      if (d.change_count === 0 || confirm("Discard this draft and its changes?")) act(api.draftDiscard);
    }}, icon("x", "icon-sm"), "Discard draft"));
  } else if (!d && v.can_edit && v.running) {
    actions.push(h("button", {class: "btn btn-primary", type: "button", disabled: st.busy, onclick: () => act(() => api.draftStart({}))}, icon("edit", "icon-sm"), "Start a draft"));
  }
  if (d || v.running) {
    actions.push(h("button", {class: "btn btn-ghost", type: "button", onclick: () => { st.showFull = !st.showFull; render(); }},
      st.showFull ? "Hide network.toml" : "Whole network.toml"));
  }
  mount(st.root,
    head("Edit config", sub, actions),
    banners(v),
    st.showFull ? h("section", {class: "card"}, h("div", {class: "card-body"},
      tomlBlock((d || v.running).full_toml, {filename: "network.toml", title: d ? "The draft as network.toml (comments are not kept)" : "The running config as network.toml"}))) : null,
    h("div", {class: "editor-grid"},
      h("div", {class: "editor-main"}, sectionsCard(v), v.can_edit && d ? pasteCard() : null),
      h("aside", {class: "editor-side"}, reviewCard(v), d ? changesCard(d, v.can_edit) : null)));
}

function alert(kind, ...content) {
  return h("div", {class: `alert ${kind}`}, icon({info: "shield", ok: "check"}[kind] || "alert"), h("div", {class: "alert-body"}, content));
}

function banners(v) {
  const out = [];
  const d = v.draft;
  if (st.notice) {
    out.push(alert(st.notice.bad ? "bad" : "info", st.notice.text,
      h("button", {class: "btn btn-sm btn-ghost alert-close", type: "button", "aria-label": "Dismiss", onclick: () => { st.notice = null; render(); }}, icon("x", "icon-sm"))));
  }
  if (v.running_error) out.push(alert("bad", h("b", {}, "The hub does not answer: "), v.running_error));
  if (!v.running && !v.running_error) {
    out.push(alert("info", "The hub runs no signed config yet. Sign the network's first config with ", h("code", {}, "ircd network sign"), " and post it with ", h("code", {}, "ircd network push --fetch"), "; then edit it here."));
  }
  if (!v.can_edit) {
    out.push(alert("info", st.env.session.network_admin_key
      ? "You can read the config and its history here; only admins of a writable ircu3-admin edit it."
      : "No network admin key is configured, so this ircu3-admin is read-only: you can read the config and its history here. Set network_admin_key in admin.toml to edit."));
  } else if (!v.apply.enabled) {
    out.push(alert("warn", h("b", {}, "Sign and apply is disabled. "), v.apply.reasons.join(" "),
      " Drafts, the paste and the review still work."));
  }
  if (d && d.stale) {
    out.push(alert("warn", h("b", {}, "The network config changed since this draft started. "),
      `The draft is based on head ${short(d.base_head)}; the hub runs ${short(v.running && v.running.head)}. Rebase the draft to re-apply its changes onto the running config.`,
      h("div", {class: "alert-actions"}, h("button", {class: "btn btn-sm", type: "button", disabled: st.busy, onclick: rebase}, "Rebase the draft"))));
  }
  if (d && d.problems.length) {
    out.push(alert("bad", h("b", {}, "ircd network sign would refuse this draft: "), d.problems.join("; ")));
  }
  return out.length ? h("div", {class: "alerts"}, out) : null;
}

function sectionsCard(v) {
  const d = v.draft;
  const src = d || v.running;
  const sections = v.sections;
  if (!sections.some(s => s.key === st.tab)) st.tab = sections[0].key;
  const section = sections.find(s => s.key === st.tab);
  const status = d ? d.status : {};
  const count = s => {
    if (!src) return "";
    switch (s.keyed) {
      case "member": return (src.doc.member || []).length;
      case "link": return (src.doc.link || []).length;
      case "service": return (src.doc.service || []).length;
      case "check": return ((src.doc.registration || {}).check || []).length;
      case "oper_class": return Object.keys(src.doc.oper_class || {}).length;
      default: return "";
    }
  };
  const tabs = h("div", {class: "sec-tabs", role: "tablist", "aria-label": "Sections of network.toml"}, sections.map(s =>
    h("button", {type: "button", role: "tab", class: s.key === st.tab ? "active" : "", "aria-selected": String(s.key === st.tab),
      onclick: () => { st.tab = s.key; st.form = null; render(); }},
    s.title, count(s) !== "" ? h("span", {class: "count"}, String(count(s))) : null,
    status[s.key] && status[s.key].changed ? h("span", {class: "changed-dot", title: "Changed in the draft"}) : null)));
  if (!src) return h("section", {class: "card"}, tabs);
  const ctx = {
    draft: d,
    doc: src.doc,
    baseDoc: d ? d.base_doc : src.doc,
    status: status[section.key],
    toml: src.toml,
    adminKey: src.admin_key,
    privileges: v.privileges,
    editable: !!(d && v.can_edit) && !st.busy,
    form: st.form,
    openForm: f => { st.form = f; render(); },
    edit: (edit, opts) => act(() => api.draftEdit(edit), opts),
    check: edit => api.draftEdit(edit, true),
    lost: () => st.env.lost(),
    toast: (text, kind) => st.env.toast(text, kind),
    notify: (text, bad) => { st.notice = {text, bad}; if (bad) st.env.toast(text, "bad"); render(); },
  };
  const hint = !d && v.can_edit && v.running
    ? h("p", {class: "muted section-hint"}, "Start a draft to change the config; until then this is the running config, read-only.")
    : null;
  return h("section", {class: "card sections-card"},
    h("div", {class: "card-head"}, tabs),
    h("div", {class: "card-body section-body"}, hint, sectionView(ctx, section)));
}

// ---- paste ----

function pasteCard() {
  const p = st.paste;
  const ta = h("textarea", {class: "paste-text mono", rows: 9, spellcheck: "false", "aria-label": "network.toml tables to merge",
    placeholder: "[jupe]\nnick = [\"X\", \"W\", \"ChanServ\", \"NickServ\"]\n\nOnly the tables you paste change; everything else in the config stays as it is.",
    oninput: ev => { p.text = ev.target.value; p.preview = null; p.errors = null; }});
  ta.value = p.text;
  const replace = h("input", {type: "checkbox", id: "paste-replace", onchange: ev => { p.replace = ev.target.checked; p.preview = null; }});
  replace.checked = p.replace;
  const run = async merge => {
    if (!p.text.trim()) return;
    st.busy = true;
    try {
      const res = await api.draftPaste(p.text, p.replace, merge);
      if (merge) {
        await take(res);
        st.notice = {text: "Merged into the draft.", bad: false};
        st.paste = {text: "", replace: p.replace, preview: null, errors: null};
        st.result = null;
      } else {
        p.preview = res;
        p.errors = null;
      }
    } catch (e) {
      if (e.status === 401) return st.env.lost();
      p.preview = null;
      p.errors = (e.data && e.data.errors) || [{line: null, message: e.message}];
      st.env.toast(merge ? `Not merged: ${e.message}` : e.message, "bad");
    } finally {
      st.busy = false;
      render();
    }
  };
  let result = null;
  if (p.errors) {
    result = h("div", {class: "paste-result bad"}, h("b", {}, "Not merged:"),
      h("ul", {class: "problem-list"}, p.errors.map(e => h("li", {}, e.line ? h("span", {class: "badge broken plain"}, `line ${e.line}`) : null, " ", e.message))));
  } else if (p.preview) {
    const items = p.preview.items;
    result = h("div", {class: "paste-result"},
      h("b", {}, `Parsed: ${plural(items.length, "table entry", "table entries")}.`),
      h("ul", {class: "paste-items"}, items.map(i => h("li", {}, h("span", {class: `badge ${{added: "up", replaced: "asym", set: "accent", unchanged: "plain"}[i.action]}`}, i.action), " ", i.what))),
      p.preview.problems.length ? alert("bad", "After merging, ircd network sign would refuse the draft: ", p.preview.problems.join("; ")) : null,
      warningList(p.preview.diff),
      h("details", {}, h("summary", {}, "Field-by-field"), changeList(p.preview.diff, {empty: "No change to the draft."})));
  }
  return h("section", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Paste network.toml"),
      h("span", {class: "card-sub"}, "Merges only the tables you paste into the draft (a [jupe] list, a rustworld grant, a [[member]] with its [[link]]s, an [oper_class], [settings]…); nothing else changes. Check shows exactly what it adds or replaces.")),
    h("div", {class: "card-body paste-body"}, ta,
      h("div", {class: "paste-actions"},
        h("label", {class: "check", for: "paste-replace"}, replace, h("span", {}, "Replace existing members")),
        h("span", {class: "spacer"}),
        h("button", {class: "btn", type: "button", disabled: st.busy, onclick: () => run(false)}, "Check"),
        h("button", {class: "btn btn-primary", type: "button", disabled: st.busy || !!p.errors, onclick: () => run(true)}, "Merge into draft"),
        h("button", {class: "btn btn-ghost", type: "button", onclick: () => { st.paste = {text: "", replace: p.replace, preview: null, errors: null}; render(); }}, "Clear")),
      result));
}

// ---- review and apply ----

async function rebase() {
  st.busy = true;
  try {
    const res = await api.draftRebase();
    await take(res);
    st.result = {outcome: "rebased", conflicts: res.conflicts};
    st.notice = null;
  } catch (e) {
    if (e.status === 401) return st.env.lost();
    fail(e.message);
  } finally {
    st.busy = false;
    render();
  }
}

async function signAndApply() {
  const r = st.review;
  if (!r) return;
  st.busy = true;
  st.result = {outcome: "running"};
  render();
  try {
    st.result = await api.apply(r.digest, st.confirm);
  } catch (e) {
    if (e.status === 401) return st.env.lost();
    st.result = e.data && e.data.outcome ? e.data : {outcome: "error", error: e.message};
    st.env.toast(`Not applied: ${e.message}`, "bad");
  }
  st.busy = false;
  const result = st.result;
  await load();
  st.result = result;
  st.confirm = false;
  render();
}

function reviewCard(v) {
  const d = v.draft;
  const r = st.review;
  const body = [];
  if (!d) {
    body.push(h("p", {class: "muted"}, v.can_edit ? "Start a draft, change it, and review the field-by-field diff here before signing." : "No draft."));
  } else if (r) {
    const n = r.diff.changes.filter(c => c.path !== "version").length;
    body.push(h("div", {class: "review-meta"},
      h("span", {class: "chip chip-mono"}, `base v${r.base_version} · ${short(r.base_head)}`),
      h("span", {class: "chip"}, plural(n, "change"))));
    body.push(warningList(r.diff));
    body.push(changeList(r.diff, {empty: "The draft has no changes yet."}));
    if (r.danger) {
      const c = h("input", {type: "checkbox", id: "confirm-danger", onchange: ev => { st.confirm = ev.target.checked; render(); }});
      c.checked = st.confirm;
      body.push(h("label", {class: "check confirm", for: "confirm-danger"}, c, h("span", {}, "I have read the danger warnings")));
    }
    const blocked = !r.apply.enabled || n === 0 || r.problems.length > 0 || (r.danger && !st.confirm) || st.busy;
    body.push(h("button", {class: "btn btn-primary btn-block", type: "button", disabled: blocked, onclick: signAndApply},
      icon("shield", "icon-sm"), st.busy && st.result && st.result.outcome === "running" ? "Signing and applying…" : "Sign and apply"));
    body.push(h("p", {class: "muted small"},
      `Signed here with the network admin key as version ${r.version}, then posted to the hub with If-Match on head ${short(r.base_head)}. If the config changed in between, the hub refuses it and you get the three-way diff.`));
  }
  if (st.result) body.push(resultView(st.result));
  return h("section", {class: "card review-card"},
    h("div", {class: "card-head"}, h("h2", {}, "Review and apply")),
    h("div", {class: "card-body"}, body));
}

function resultView(res) {
  const conf = res.confirmed;
  const confirmed = conf ? ` · confirmed by ${conf.members} of ${conf.of} members` : "";
  switch (res.outcome) {
    case "running":
      return alert("info", "Signing and posting; then reading the outcome back from the chain…");
    case "applied":
      return alert("ok", h("b", {}, "Applied "), `as version ${res.version} (head ${short(res.head)})${confirmed}.`);
    case "applied_over_unseen":
      return h("div", {class: "result"},
        alert("warn", h("b", {}, "Applied over a change you had not seen. "),
          `Version ${res.version} replaced version ${res.parent_version ?? "?"}, posted at another member at the same moment; its changes below were overwritten${confirmed}.`,
          res.recovery && res.recovery.loaded ? " They are loaded into a new draft: review and apply it to restore them." : ""),
        res.overwritten ? changeList(res.overwritten, {empty: "Nothing of it was lost."}) : null);
    case "overtaken":
      return alert("bad", h("b", {}, "Not applied. "),
        `Version ${res.head_version}, posted at another member at the same moment, came first. Rebase the draft onto it and apply again.`,
        h("div", {class: "alert-actions"}, h("button", {class: "btn btn-sm", type: "button", onclick: rebase}, "Rebase the draft")));
    case "pending":
      return alert("info", h("b", {}, "Posted. "), `The hub has not shown version ${res.version} yet (its head is at version ${res.head_version}). Check the History page in a moment.`);
    case "stale":
      return h("div", {class: "result"},
        alert("warn", h("b", {}, "Not applied: the config changed since this draft started. "),
          `The hub runs version ${res.head_version ?? "?"} (head ${short(res.head)}). Below, what changed there and what your draft changes, both from your draft's base.`,
          h("div", {class: "alert-actions"}, h("button", {class: "btn btn-sm btn-primary", type: "button", onclick: rebase}, "Rebase the draft onto it"))),
        h("div", {class: "threeway"},
          h("div", {}, h("h3", {}, "Changed on the network"), changeList(res.theirs, {empty: "Nothing."})),
          h("div", {}, h("h3", {}, "Your draft"), changeList(res.ours))));
    case "rebased":
      return res.conflicts.length
        ? h("div", {class: "result"}, alert("warn", h("b", {}, "Rebased, with conflicts. "),
          "Both the network and your draft changed these; the draft keeps your value. Check them in the review above."),
        h("ul", {class: "diff-list"}, res.conflicts.map(c => h("li", {class: "diff-line changed"}, h("span", {class: "diff-sign"}, "!"),
          h("span", {class: "diff-path mono"}, c.path),
          h("span", {class: "diff-values mono"}, "theirs ", h("span", {class: "before"}, JSON.stringify(c.theirs ?? null)), " · yours ", h("span", {class: "after"}, JSON.stringify(c.ours ?? null)))))))
        : alert("ok", h("b", {}, "Rebased. "), "The draft's changes now sit on the running config, without conflicts.");
    default:
      return alert("bad", h("b", {}, res.outcome === "refused" ? "Refused. " : "Not applied. "), res.error || "");
  }
}

function changesCard(d, canEdit) {
  return h("section", {class: "card"},
    h("div", {class: "card-head"}, h("h2", {}, "Draft changes"), h("span", {class: "card-sub"}, "newest first")),
    h("div", {class: "card-body"}, d.changes.length
      ? h("ol", {class: "change-log"}, d.changes.map((c, i) => h("li", {class: i === 0 ? "latest" : ""}, h("span", {}, c),
        i === 0 && canEdit ? h("button", {class: "btn btn-sm btn-ghost", type: "button", disabled: st.busy, onclick: () => act(api.draftUndo)}, "Undo") : null)))
      : h("p", {class: "muted"}, "No changes yet.")));
}
