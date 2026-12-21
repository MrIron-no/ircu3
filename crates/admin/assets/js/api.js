// The browser side of /api: JSON in and out, the session's CSRF token on every POST.

let csrf = "";

export class ApiError extends Error {
  constructor(status, message, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function call(method, path, body) {
  const headers = {"Accept": "application/json"};
  const init = {method, headers, credentials: "same-origin", cache: "no-store"};
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
    headers["X-CSRF-Token"] = csrf;
    init.body = JSON.stringify(body ?? {});
  }
  let resp;
  try {
    resp = await fetch(path, init);
  } catch (e) {
    throw new ApiError(0, "ircu3-admin is not reachable");
  }
  // Errors are JSON ({error}) from ircu3-admin, but a proxy or the framework may answer in plain text: keep its words.
  const text = await resp.text().catch(() => "");
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (e) {
    data = null;
  }
  if (!resp.ok) {
    const reason = (data && data.error) || `${text.trim().slice(0, 300) || resp.statusText} (HTTP ${resp.status})`.trim();
    throw new ApiError(resp.status, reason, data);
  }
  return data;
}

/** The current session, or null when a login is needed. */
export async function session() {
  try {
    const s = await call("GET", "/api/session");
    csrf = s.csrf;
    return s;
  } catch (e) {
    if (e.status === 401) return null;
    throw e;
  }
}

export async function login(name, password) {
  const s = await call("POST", "/api/login", {name, password});
  csrf = s.csrf;
  return s;
}

export async function logout() {
  await call("POST", "/api/logout", {});
  csrf = "";
}

export const map = () => call("GET", "/api/map");
export const mesh = () => call("GET", "/api/mesh");
export const compare = () => call("GET", "/api/compare");
export const layout = () => call("GET", "/api/layout");
export const saveLayout = positions => call("POST", "/api/layout", {positions});
export const audit = () => call("GET", "/api/audit");
export const users = () => call("GET", "/api/users");

// User and channel lookups (the diagnostics page); `cursor` is the previous page's `next`.
const query = params => Object.entries(params)
  .filter(([, v]) => v != null && v !== "")
  .map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
export const lookupUsers = (q, cursor, limit) => call("GET", `/api/lookup/users?${query({q, cursor, limit})}`);
export const lookupChannels = (q, cursor, limit) => call("GET", `/api/lookup/channels?${query({q, cursor, limit})}`);
export const lookupChannel = (name, cursor, limit) =>
  call("GET", `/api/lookup/channel?${query({name, cursor, limit})}`);

// The network config editor and the history.
export const editor = () => call("GET", "/api/network/editor");
export const draftStart = (body = {}) => call("POST", "/api/network/draft/start", body);
/** One edit of the draft; with `check`, only what it would do (nothing changes). */
export const draftEdit = (edit, check = false) => call("POST", "/api/network/draft/edit", check ? {edit, check} : {edit});
export const draftUndo = () => call("POST", "/api/network/draft/undo", {});
export const draftDiscard = () => call("POST", "/api/network/draft/discard", {});
export const draftPaste = (text, replace, merge) => call("POST", "/api/network/draft/paste", {text, replace, merge});
export const draftRebase = () => call("POST", "/api/network/draft/rebase", {});
export const review = () => call("GET", "/api/network/review");
export const apply = (digest, confirmDanger) =>
  call("POST", "/api/network/apply", {digest, confirm_danger: confirmDanger});
export const chain = () => call("GET", "/api/network/chain");
export const chainDiff = (from, to) =>
  call("GET", `/api/network/chain/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
export const chainToml = id => call("GET", `/api/network/chain/${encodeURIComponent(id)}/toml`);
