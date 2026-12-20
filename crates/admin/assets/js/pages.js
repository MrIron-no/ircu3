// The smaller pages: audit log, users, and the sections later versions fill in.

import {h, icon, dateTime} from "./dom.js";

function head(title, sub) {
  return h("div", {class: "page-head"}, h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null));
}

export function placeholder(title, iconName, text) {
  return [head(title),
    h("section", {class: "card placeholder"},
      h("div", {class: "big"}, icon(iconName)),
      h("h2", {}, "Not in this version"),
      h("p", {}, text))];
}

export function adminsOnly(title) {
  return [head(title), h("section", {class: "card placeholder"},
    h("div", {class: "big"}, icon("shield")), h("h2", {}, "Admins only"),
    h("p", {}, "Your role is viewer."))];
}

export function auditPage(data) {
  const rows = data.entries.map(e => h("tr", {},
    h("td", {}, dateTime(e.unix_ms)),
    h("td", {class: "name"}, e.user),
    h("td", {}, e.action),
    h("td", {}, h("span", {class: `badge ${e.result === "ok" ? "up" : e.result === "denied" ? "broken" : "asym"}`}, e.result)),
    h("td", {class: "mono"}, e.address || ""),
    h("td", {class: "wrap"}, e.detail || "")));
  const body = !data.enabled
    ? h("p", {class: "muted"}, "No audit log is kept: set audit_log in admin.toml.")
    : rows.length ? h("div", {class: "table-wrap"}, h("table", {class: "table"},
      h("thead", {}, h("tr", {}, ["Time", "User", "Action", "Result", "Address", "Detail"].map(c => h("th", {scope: "col"}, c)))),
      h("tbody", {}, rows)))
      : h("p", {class: "muted"}, "Nothing recorded yet.");
  return [head("Audit log", "Newest first: sign-ins, failed sign-ins and sign-outs."),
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
