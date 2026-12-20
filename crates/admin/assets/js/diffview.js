// Rendering of config diffs (netdiff's changes and warnings), TOML blocks with a copy button, and short ids.

import {h, icon} from "./dom.js";

export const short = id => (id || "").slice(0, 12);

/** A compact JSON value for a diff line. */
function value(v) {
  if (v === undefined || v === null) return "";
  const text = typeof v === "string" ? JSON.stringify(v) : JSON.stringify(v);
  return text.length > 160 ? text.slice(0, 157) + "…" : text;
}

const SIGN = {added: "+", removed: "−", changed: "~"};

/** The changes of a diff, one line each; `skipVersion` leaves the version line out. */
export function changeList(diff, {skipVersion = true, empty = "No changes."} = {}) {
  const changes = (diff && diff.changes || []).filter(c => !(skipVersion && c.path === "version"));
  if (!changes.length) return h("p", {class: "muted diff-empty"}, empty);
  return h("ul", {class: "diff-list"}, changes.map(c => h("li", {class: `diff-line ${c.kind}`},
    h("span", {class: "diff-sign", "aria-label": c.kind}, SIGN[c.kind] || "·"),
    h("span", {class: "diff-path mono"}, c.path),
    c.kind === "changed"
      ? h("span", {class: "diff-values mono"}, h("span", {class: "before"}, value(c.before)), " → ", h("span", {class: "after"}, value(c.after)))
      : h("span", {class: "diff-values mono"}, value(c.kind === "added" ? c.after : c.before)))));
}

/** The diff's warnings: danger first. */
export function warningList(diff) {
  const warnings = (diff && diff.warnings || []).slice().sort((a, b) => (a.level === "danger" ? 0 : 1) - (b.level === "danger" ? 0 : 1));
  if (!warnings.length) return null;
  return h("div", {class: "alerts"}, warnings.map(w => h("div", {class: `alert ${w.level === "danger" ? "bad" : "warn"}`},
    icon("alert"), h("div", {}, h("b", {}, w.level === "danger" ? "Danger: " : "Caution: "), w.message))));
}

/** Copies `text` to the clipboard; `button` says so for a moment. */
export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    // No clipboard API (a non-secure context): select the text for a manual copy.
    const ta = h("textarea", {class: "offscreen", "aria-hidden": "true"});
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  if (button) {
    const before = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = before; }, 1200);
  }
}

/** A block of TOML with Copy (and, with `filename`, Download) buttons. */
export function tomlBlock(text, {filename = null, title = null} = {}) {
  const copyButton = h("button", {class: "btn btn-sm", type: "button", onclick: ev => copy(text, ev.currentTarget)}, "Copy");
  const download = filename ? h("button", {class: "btn btn-sm", type: "button", onclick: () => {
    const url = URL.createObjectURL(new Blob([text], {type: "application/toml"}));
    const a = h("a", {href: url, download: filename});
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }}, "Download") : null;
  return h("div", {class: "toml-block"},
    h("div", {class: "toml-head"}, title ? h("span", {class: "muted"}, title) : null, h("span", {class: "spacer"}), copyButton, download),
    h("pre", {class: "toml mono"}, text));
}

/** "1766192745012" -> a date when the version looks like a signing time in Unix milliseconds. */
export function versionTime(version) {
  return version > 1e12 && version < 1e14 ? new Date(version).toLocaleString() : "";
}
