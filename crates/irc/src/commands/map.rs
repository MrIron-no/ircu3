//! `MAP [<mask>]` — IRCu `m_map.c` `m_map` (line 171): a matrix of the mesh, not IRCu's spanning tree (see
//! [`super::servers`] for the model and the head-in-sand rules).

use crate::commands::servers::{
    MapLink, MapServer, P10Entry, disabled, mask_matches_name, mesh, p10_tree,
};
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `MAP`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let his = server.his_for(conn);
    let lines = if his.map {
        vec![disabled(server, conn, "MAP")]
    } else {
        map(server, conn, line.params.first().map(String::as_str))
    };
    server.reply(conn, lines);
}

fn map(server: &Server, conn: ConnId, mask: Option<&str>) -> Vec<IrcLine> {
    let s = &server.config().server_name;
    let nick = server.nick_of(conn);
    let mut mesh = mesh(server);
    for (srv, full) in mesh.servers.iter_mut().zip(&mesh.full_names) {
        srv.listed = mask_matches_name(mask, full);
    }
    let mut out: Vec<IrcLine> = render_map(&mesh.servers, &mesh.links)
        .iter()
        .map(|text| numeric::rpl_map(s, nick, text))
        .collect();
    // The P10 tree behind the border (p10-border.md §4.5), drawn as ircu2's `dump_map` draws its tree.
    let tree = p10_tree(server);
    if let Some(root) = tree.first().map(|e| e.uplink.clone()) {
        out.push(numeric::rpl_map(s, nick, &format!("{root} (P10)")));
        for text in render_p10_tree(&tree, |name| mask_matches_name(mask, name)) {
            out.push(numeric::rpl_map(s, nick, &text));
        }
    }
    out.push(numeric::rpl_mapend(s, nick));
    out
}

/// The MAP lines for the P10 tree `entries` (depth first, as `p10_tree` lists them), below a root line: `|-` before
/// a server with a later sibling, `` `- `` before the last, `| ` under a branch still open (ircu2 `m_map.c`
/// `dump_map`). As there, a server whose name `listed` refuses is left out with everything behind it.
pub(crate) fn render_p10_tree(entries: &[P10Entry], listed: impl Fn(&str) -> bool) -> Vec<String> {
    // The entries shown: a refused server hides its subtree (the entries after it that are deeper).
    let mut shown: Vec<&P10Entry> = Vec::new();
    let mut hidden_below: Option<u32> = None;
    for e in entries {
        match hidden_below {
            Some(d) if e.depth > d => continue,
            _ => hidden_below = None,
        }
        if listed(&e.name) {
            shown.push(e);
        } else {
            hidden_below = Some(e.depth);
        }
    }
    // Whether an entry is the last of its siblings: no later entry at its depth before one shallower.
    let last: Vec<bool> = (0..shown.len())
        .map(|i| {
            let d = shown[i].depth;
            shown[i + 1..]
                .iter()
                .find(|e| e.depth <= d)
                .is_none_or(|e| e.depth < d)
        })
        .collect();
    let mut open: Vec<bool> = Vec::new();
    let mut out = Vec::new();
    for (i, e) in shown.iter().enumerate() {
        let depth = e.depth.max(1) as usize;
        open.truncate(depth - 1);
        open.resize(depth - 1, false);
        let mut line: String = open.iter().map(|&o| if o { "| " } else { "  " }).collect();
        line.push_str(if last[i] { "`-" } else { "|-" });
        line.push_str(&format!("{} {}u", e.name, e.users));
        out.push(line);
        open.push(!last[i]);
    }
    out
}

/// The MAP text lines (without numerics) for `servers` (rows in order) and `links`.
pub(crate) fn render_map(servers: &[MapServer], links: &[MapLink]) -> Vec<String> {
    let linked = |i: usize| links.iter().any(|l| l.a == i || l.b == i);
    let mut columns: Vec<usize> = (0..servers.len()).filter(|&i| servers[i].hub).collect();
    if columns.is_empty() {
        columns = (0..servers.len()).filter(|&i| linked(i)).collect();
    }
    columns.sort_by(|&a, &b| servers[a].name.cmp(&servers[b].name));
    let link = |a: usize, b: usize| {
        links
            .iter()
            .find(|l| (l.a == a && l.b == b) || (l.a == b && l.b == a))
    };
    let rows: Vec<usize> = (0..servers.len()).filter(|&i| servers[i].listed).collect();
    let label = |i: usize| {
        let srv = &servers[i];
        format!("{}{}", srv.name, if srv.me { "*" } else { "" })
    };
    let users = |i: usize| {
        let srv = &servers[i];
        if srv.online {
            format!("{}u", srv.users)
        } else {
            "-".to_string()
        }
    };
    let label_w = rows.iter().map(|&i| label(i).len()).max().unwrap_or(0);
    let users_w = rows.iter().map(|&i| users(i).len()).max().unwrap_or(0);
    let any_offline = rows.iter().any(|&i| !servers[i].online);
    const OFFLINE: &str = "(offline)";
    let prefix = |i: usize| {
        let mut p = format!("{:<label_w$}  {:>users_w$}", label(i), users(i));
        if any_offline {
            let status = if servers[i].online { "" } else { OFFLINE };
            p.push_str(&format!("  {status:<w$}", w = OFFLINE.len()));
        }
        p
    };
    let mut out = Vec::new();
    if !columns.is_empty() && !rows.is_empty() {
        let width = prefix(rows[0]).len();
        let names: Vec<&str> = columns.iter().map(|&c| servers[c].name.as_str()).collect();
        out.push(format!("{}  {}", " ".repeat(width), names.join(" ")));
    }
    for &r in &rows {
        let cells: Vec<String> = columns
            .iter()
            .map(|&c| {
                let cell = if c == r {
                    '-'
                } else {
                    match link(r, c) {
                        Some(l) if l.up => 'o',
                        Some(_) => 'x',
                        None => '.',
                    }
                };
                format!("{cell:^w$}", w = servers[c].name.len())
            })
            .collect();
        let line = if cells.is_empty() {
            prefix(r)
        } else {
            format!("{}  {}", prefix(r), cells.join(" "))
        };
        out.push(line.trim_end().to_string());
    }
    let is_column = |i: usize| columns.contains(&i);
    for l in links {
        if is_column(l.a) || is_column(l.b) || !(servers[l.a].listed || servers[l.b].listed) {
            continue;
        }
        let (a, b) = (&servers[l.a].name, &servers[l.b].name);
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        out.push(format!("{a} <-> {b} {}", if l.up { 'o' } else { 'x' }));
    }
    out
}

#[cfg(test)]
mod tests;
