// The smaller pages: audit log, users, and the admins-only notice.

import {h, icon, dateTime} from "./dom.js";

function head(title, sub) {
  return h("div", {class: "page-head"}, h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null));
}

export function adminsOnly(title) {
  return [head(title), h("section", {class: "card placeholder"},
    h("div", {class: "big"}, icon("shield")), h("h2", {}, "Admins only"),
    h("p", {}, "Your role is viewer."))];
}

const GOOD = ["ok", "applied"];
const BAD = ["denied", "refused", "error", "overtaken", "stale"];

function resultClass(result) {
  return GOOD.includes(result) ? "up" : BAD.includes(result) ? "broken" : "asym";
}

export function auditPage(data) {
  const rows = data.entries.map(e => h("tr", {},
    h("td", {}, dateTime(e.unix_ms)),
    h("td", {class: "name"}, e.user),
    h("td", {}, e.action),
    h("td", {}, h("span", {class: `badge ${resultClass(e.result)}`}, e.result)),
    h("td", {class: "mono"}, e.address || ""),
    h("td", {class: "wrap"}, e.detail || "",
      e.base_head || e.new_head ? h("div", {class: "mono muted small"},
        e.base_head ? `base ${e.base_head.slice(0, 12)}` : "", e.base_head && e.new_head ? " → " : "",
        e.new_head ? `new ${e.new_head.slice(0, 12)}` : "") : null)));
  const body = !data.enabled
    ? h("p", {class: "muted"}, "No audit log is kept: set audit_log in admin.toml.")
    : rows.length ? h("div", {class: "table-wrap"}, h("table", {class: "table"},
      h("thead", {}, h("tr", {}, ["Time", "User", "Action", "Result", "Address", "Detail"].map(c => h("th", {scope: "col"}, c)))),
      h("tbody", {}, rows)))
      : h("p", {class: "muted"}, "Nothing recorded yet.");
  return [head("Audit log", "Newest first: sign-ins and sign-outs, every draft change and paste, every signature and apply with its outcome."),
    h("section", {class: "card"}, h("div", {class: "card-body"}, body))];
}

export function usersPage(data) {
  const rows = data.users.map(u => h("tr", {},
    h("td", {class: "name"}, u.name),
    h("td", {}, h("span", {class: `badge ${u.role === "admin" ? "accent" : "plain"}`}, u.role))));
  return [head("Users", "From the [[user]] tables of admin.toml; add a password hash with ircu3-admin hash-password."),
    h("section", {class: "card"}, h("div", {class: "card-body"},
      rows.length ? h("div", {class: "table-wrap"}, h("table", {class: "table"},
        h("thead", {}, h("tr", {}, h("th", {scope: "col"}, "Name"), h("th", {scope: "col"}, "Role"))),
        h("tbody", {}, rows)))
        : h("p", {class: "muted"}, "No logins: this ircu3-admin is open, read-only, on loopback.")))];
}
