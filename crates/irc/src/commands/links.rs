//! `LINKS [[<remote>] <mask>]` — IRCu `m_links.c` `m_links` (line 113) and `ms_links` (line 165): the online servers
//! with uplink and hops (see [`super::servers`] for the model and the head-in-sand rules). The `<remote>` form is
//! IRCu's operator-only `hunt_server_cmd` (`481`, `402`), answered here or by that server over the mesh
//! ([`crate::remote`]).

use std::collections::VecDeque;

use crate::commands::common::hunt_query;
use crate::commands::query::SERVER_INFO;
use crate::commands::servers::{disabled, mask_matches_name, mesh, p10_tree};
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::ServerQuery;
use crate::server::{ConnId, Server};

/// `LINKS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let his = server.his_for(conn);
    let p = &line.params;
    if his.links {
        let (s, nick) = (&server.config().server_name, server.nick_of(conn));
        let first = p.first().map_or("*", String::as_str);
        let lines = vec![
            numeric::rpl_endoflinks(s, nick, first),
            disabled(server, conn, "LINKS"),
        ];
        server.reply(conn, lines);
        return;
    }
    let mask = match p.get(1) {
        Some(mask) => {
            let query = ServerQuery::Links { mask: mask.clone() };
            if !hunt_query(server, conn, &p[0], true, query) {
                return;
            }
            Some(mask.as_str())
        }
        None => p.first().map(String::as_str),
    };
    let lines = report(server, server.nick_of(conn), mask);
    server.reply(conn, lines);
}

/// `364` per online server matching `mask`, then `365`, for `nick` (IRCu's `m_links`/`ms_links` listing).
pub(crate) fn report(server: &Server, nick: &str, mask: Option<&str>) -> Vec<IrcLine> {
    let s = &server.config().server_name;
    let mesh = mesh(server);
    let me = server.node().origin().server;
    let n = mesh.servers.len();
    // Breadth-first over the up links between online servers, neighbours by member name (servers are in name order
    // within each role; sort the neighbour lists by name).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for l in mesh.links.iter().filter(|l| l.up) {
        if mesh.servers[l.a].online && mesh.servers[l.b].online {
            adj[l.a].push(l.b);
            adj[l.b].push(l.a);
        }
    }
    for list in &mut adj {
        list.sort_by(|&a, &b| mesh.servers[a].name.cmp(&mesh.servers[b].name));
    }
    let mut hops: Vec<Option<(u32, usize)>> = vec![None; n];
    let mut queue = VecDeque::new();
    if let Some(root) = mesh.ids.iter().position(|&id| id == me) {
        hops[root] = Some((0, root));
        queue.push_back(root);
        while let Some(cur) = queue.pop_front() {
            let (h, _) = hops[cur].unwrap_or((0, cur));
            for &next in &adj[cur] {
                if hops[next].is_none() {
                    hops[next] = Some((h + 1, cur));
                    queue.push_back(next);
                }
            }
        }
    }
    let mut entries: Vec<(String, String, u32)> = (0..n)
        .filter(|&i| mesh.servers[i].online)
        .map(|i| {
            let (h, up) = hops[i].unwrap_or((1, usize::MAX));
            let uplink = match up {
                usize::MAX => s.clone(),
                up => mesh.full_names[up].clone(),
            };
            (mesh.full_names[i].clone(), uplink, h)
        })
        .filter(|(name, _, _)| mask_matches_name(mask, name))
        .collect();
    entries.sort();
    let mut out: Vec<IrcLine> = entries
        .iter()
        .map(|(name, uplink, h)| numeric::rpl_links(s, nick, name, uplink, *h, SERVER_INFO))
        .collect();
    // The P10 tree behind the border (p10-border.md §4.5), after the mesh.
    let border_hops = server
        .state()
        .p10
        .owner
        .and_then(|o| mesh.ids.iter().position(|&id| id == o.server))
        .and_then(|i| hops[i])
        .map_or(1, |(h, _)| h);
    for e in p10_tree(server) {
        if mask_matches_name(mask, &e.name) {
            out.push(numeric::rpl_links(
                s,
                nick,
                &e.name,
                &e.uplink,
                border_hops + e.depth,
                &e.description,
            ));
        }
    }
    out.push(numeric::rpl_endoflinks(s, nick, mask.unwrap_or("*")));
    out
}

#[cfg(test)]
mod tests;
