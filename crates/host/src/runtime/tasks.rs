//! Work the actor runs off its loop, one task per request: SASL ([`AuthBackend`](crate::auth::AuthBackend)), DNS and ident lookups
//! ([`LookupBackend`](crate::lookup::LookupBackend)), `WEBIRC` ([`WebircAuth`](crate::auth::WebircAuth)) and `OPER` ([`OperAuth`](crate::auth::OperAuth)) checks, and their cancellation.

use std::net::SocketAddr;

use ircu3_irc::lookup::{LookupRequest, WebircRequest};
use ircu3_irc::oper::OperRequest;
use ircu3_irc::sasl::AuthRequest;
use ircu3_irc::server::ConnId;
use tokio::task::AbortHandle;

use crate::auth::AuthContext;

use super::{Actor, AuthInflight, Command, LookupInflight, OperInflight, WebircInflight};

impl Actor {
    /// Drops the auth request in flight for `conn`, if any (the backend future is cancelled).
    pub(super) fn cancel_auth(&mut self, conn: ConnId) {
        if let Some(task) = self.auth_inflight.remove(&conn).and_then(|a| a.task) {
            task.abort();
        }
    }

    /// Aborts the DNS/ident tasks of `conn`, if any.
    pub(super) fn cancel_lookup(&mut self, conn: ConnId) {
        if let Some(l) = self.lookup_inflight.remove(&conn) {
            for task in l.tasks {
                task.abort();
            }
        }
    }

    /// Aborts the `WEBIRC` check of `conn`, if any.
    pub(super) fn cancel_webirc(&mut self, conn: ConnId) {
        if let Some(task) = self.webirc_inflight.remove(&conn).and_then(|w| w.task) {
            task.abort();
        }
    }

    /// Aborts the `OPER` check of `conn`, if any.
    pub(super) fn cancel_oper(&mut self, conn: ConnId) {
        if let Some(task) = self.oper_inflight.remove(&conn).and_then(|o| o.task) {
            task.abort();
        }
    }

    /// Checks an `OPER` password on [`OperAuth`](crate::auth::OperAuth); the verdict comes back as [`Command::OperDone`].
    pub(super) fn spawn_oper(&mut self, conn: ConnId, attempt: u64, request: OperRequest) {
        self.cancel_oper(conn);
        let task = if self.frozen {
            None
        } else {
            self.run_oper(conn, attempt, request.clone())
        };
        self.oper_inflight.insert(
            conn,
            OperInflight {
                attempt,
                request,
                task,
            },
        );
    }

    /// Starts the `OPER` check; `None` if the actor is going away.
    fn run_oper(
        &mut self,
        conn: ConnId,
        attempt: u64,
        request: OperRequest,
    ) -> Option<AbortHandle> {
        let cmd = self.cmd.upgrade()?;
        let verdict = self.oper.check(request);
        Some(self.auth_tasks.spawn(async move {
            let result = verdict.await;
            let _ = cmd
                .send(Command::OperDone {
                    conn,
                    attempt,
                    result,
                })
                .await;
        }))
    }

    /// Starts the lookups `request` asks for; each answer comes back as [`Command::LookupDone`].
    pub(super) fn spawn_lookup(&mut self, conn: ConnId, attempt: u64, request: LookupRequest) {
        self.cancel_lookup(conn);
        let tasks = if self.frozen {
            Vec::new()
        } else {
            self.run_lookup(conn, attempt, &request)
        };
        let remaining = u8::from(request.dns) + u8::from(request.ident);
        self.lookup_inflight.insert(
            conn,
            LookupInflight {
                attempt,
                request,
                remaining,
                tasks,
            },
        );
    }

    /// Starts one task per lookup of `request`; none if the actor is going away.
    fn run_lookup(
        &mut self,
        conn: ConnId,
        attempt: u64,
        request: &LookupRequest,
    ) -> Vec<AbortHandle> {
        let Some(cmd) = self.cmd.upgrade() else {
            return Vec::new();
        };
        let mut futures = Vec::new();
        if request.dns {
            futures.push(self.lookup.dns(request.ip));
        }
        if request.ident {
            let local = SocketAddr::new(
                request
                    .local_ip
                    .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()),
                request.local_port,
            );
            let remote = SocketAddr::new(request.ip, request.remote_port);
            futures.push(self.lookup.ident(local, remote));
        }
        futures
            .into_iter()
            .map(|fut| {
                let cmd = cmd.clone();
                self.auth_tasks.spawn(async move {
                    let result = fut.await;
                    let _ = cmd
                        .send(Command::LookupDone {
                            conn,
                            attempt,
                            result,
                        })
                        .await;
                })
            })
            .collect()
    }

    /// Checks a `WEBIRC` on [`WebircAuth`](crate::auth::WebircAuth); the verdict comes back as [`Command::WebircDone`].
    pub(super) fn spawn_webirc(&mut self, conn: ConnId, attempt: u64, request: WebircRequest) {
        self.cancel_webirc(conn);
        let task = if self.frozen {
            None
        } else {
            self.run_webirc(conn, attempt, request.clone())
        };
        self.webirc_inflight.insert(
            conn,
            WebircInflight {
                attempt,
                request,
                task,
            },
        );
    }

    /// Starts the `WEBIRC` check; `None` if the actor is going away.
    fn run_webirc(
        &mut self,
        conn: ConnId,
        attempt: u64,
        request: WebircRequest,
    ) -> Option<AbortHandle> {
        let cmd = self.cmd.upgrade()?;
        let verdict = self.webirc.check(request);
        Some(self.auth_tasks.spawn(async move {
            let result = verdict.await;
            let _ = cmd
                .send(Command::WebircDone {
                    conn,
                    attempt,
                    result,
                })
                .await;
        }))
    }

    /// Runs a service member's account lookup `id` of `name` on the auth backend (the policy service); the answer
    /// comes back as [`Command::AccountLookupDone`]. Not carried over a hot reload: a lookup in flight then is
    /// answered by its asker's timeout (it asks another member).
    pub(super) fn spawn_account_lookup(&mut self, id: u64, name: String) {
        if self.frozen {
            return;
        }
        let Some(cmd) = self.cmd.upgrade() else {
            return;
        };
        let request_id = format!("{}-lookup-{id}", self.server.node().config().server_name);
        let result = self.auth.account_lookup(name, request_id);
        self.auth_tasks.spawn(async move {
            let result = result.await;
            let _ = cmd.send(Command::AccountLookupDone { id, result }).await;
        });
    }

    /// Runs `request` on the auth backend; the answer comes back as [`Command::AuthDone`].
    pub(super) fn spawn_auth(&mut self, conn: ConnId, attempt: u64, request: AuthRequest) {
        // The connection has one request at a time; a leftover would be stale.
        self.cancel_auth(conn);
        let task = if self.frozen {
            None
        } else {
            self.run_auth(conn, attempt, request.clone())
        };
        let inflight = AuthInflight {
            attempt,
            request,
            task,
        };
        self.auth_inflight.insert(conn, inflight);
    }

    /// What the auth backend learns of `conn`'s client for `attempt`. The client's address shares the backend's wait
    /// queue fairly. The request id is `{server}-{conn}-{attempt}`: connection ids
    /// and attempts survive a hot reload, so a request reissued after a handover keeps its id (the policy service may
    /// see the same request twice and must answer it the same way).
    pub(super) fn auth_context(&self, conn: ConnId, attempt: u64) -> AuthContext {
        let client = self.server.client(conn);
        AuthContext {
            peer: client.and_then(|c| c.peer.ip.parse::<std::net::IpAddr>().ok()),
            tls: client.is_some_and(|c| c.peer.tls),
            cert_sha256: client.and_then(|c| c.peer.cert_sha256.clone()),
            request_id: format!(
                "{}-{}-{attempt}",
                self.server.node().config().server_name,
                conn.0
            ),
            nick: client.map_or_else(|| "*".to_string(), |c| c.target().to_string()),
        }
    }

    /// Starts the auth backend on `request`; `None` if the actor is going away.
    fn run_auth(
        &mut self,
        conn: ConnId,
        attempt: u64,
        request: AuthRequest,
    ) -> Option<AbortHandle> {
        let cmd = self.cmd.upgrade()?;
        let ctx = self.auth_context(conn, attempt);
        let verdict = self.auth.authenticate(request, ctx);
        let task = self.auth_tasks.spawn(async move {
            let result = verdict.await;
            let _ = cmd
                .send(Command::AuthDone {
                    conn,
                    attempt,
                    result,
                })
                .await;
        });
        Some(task)
    }
}
