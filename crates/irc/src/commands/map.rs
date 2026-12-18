//! `MAP [<mask>]` — IRCu `m_map.c` `m_map` (line 171): a matrix of the mesh, not IRCu's spanning tree (see
//! [`super::servers`] for the model and the head-in-sand rules).

use crate::commands::servers::{MapLink, MapServer, disabled, mask_matches_name, mesh, p10_tree};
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
    // The P10 tree behind the border, indented by depth (p10-border.md §4.5).
    for e in p10_tree(server) {
        if mask_matches_name(mask, &e.name) {
            let indent = "  ".repeat(e.depth as usize);
            let text = format!("{indent}`-{} {}u (P10, via {})", e.name, e.users, e.uplink);
            out.push(numeric::rpl_map(s, nick, &text));
        }
    }
    out.push(numeric::rpl_mapend(s, nick));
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
