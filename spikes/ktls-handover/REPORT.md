# kTLS handover spike: report

Run with `just spike`, which builds `spikes/ktls-handover/Dockerfile` and runs the image's default
`run` role.

**GO** (with conditions) for the hot-reload handover mechanism. **NO-GO** for treating a handover as complete TLS
session migration on kernel 6.8: a TLS 1.3 KeyUpdate after handover kills the connection.

## Result: `SPIKE FAIL`, at step 4 (KeyUpdate) only

Steps 1 to 3 pass on every run: kTLS install, SCM_RIGHTS descriptor handover, and echo by a TLS-free process. Step 4
fails the same way on every run (7 runs).

## Environment

| Item | Value |
|---|---|
| Kernel (`uname -r` in the container) | `6.8.0-117-generic` (colima VM, Ubuntu 24.04, aarch64) |
| `tls` ULP module | Not loaded by default. Loaded on the Docker host with `colima ssh -- sudo modprobe tls` (plain Linux host: `sudo modprobe tls`). A container cannot load it. Once loaded, the spike behaves the same with and without `--cap-add NET_ADMIN`. |
| Images | builder `rust:1-trixie`, runtime `debian:trixie-slim` |
| TLS | rustls 0.23.49 (ring provider), TLS 1.3 only, negotiated `TLS13_AES_256_GCM_SHA384` |
| kTLS install | `ktls` crate 6.0.2 (`config_ktls_server`), `default-features = false, features = ["ring", "tls12"]` (does not compile without `tls12`). No hand-written `setsockopt`. |
| Handover | `nix` 0.29 `sendmsg`/`recvmsg` with `ControlMessage::ScmRights` over a Unix stream socket |

## What the spike does

The binary has four roles (`src/main.rs`). `run` starts `server-b`, `server-a` and `client` as separate processes.

1. **server-a** accepts on 127.0.0.1:9443, completes the rustls handshake (`enable_secret_extraction = true`,
   `send_tls13_tickets = 0`), then calls `ktls::config_ktls_server`, which extracts the secrets and record sequence
   numbers and sets `TCP_ULP=tls`, `TLS_TX`, `TLS_RX`. It checks `getsockopt(TCP_ULP) == "tls"` and echoes lines
   1–10.
2. **server-a** checks no plaintext is buffered, takes `t0 = CLOCK_MONOTONIC`, sends the descriptor and `t0` to
   server-b with SCM_RIGHTS, and exits without `shutdown()`. It sends no secrets or sequence numbers: the kernel
   holds them.
3. **server-b** (same binary, but its code path never constructs or uses TLS state) has no TLS state. It loops on `recvmsg` (with a `TLS_GET_RECORD_TYPE` cmsg
   buffer) and `write`, echoing lines 11–20. Its `getsockopt(TCP_ULP)` also returns `"tls"`.
4. **client** (plain rustls, lock-step) calls `refresh_traffic_keys()` after line 20, flushes the KeyUpdate, sends
   lines 21–30 and checks each echo with a 5 s timeout.

## Observed output (one run, abridged)

```
[run     ] kernel (uname -r): 6.8.0-117-generic
[run     ] tls kernel module loaded: true
[server-a] step 1: rustls handshake done: Some(TLSv1_3), Some(TLS13_AES_256_GCM_SHA384)
[server-a] step 1: kTLS TX+RX installed via ktls crate, fd 7, TCP_ULP="tls"
[server-a] step 1: echoed "line 1" ... "line 10"
[server-a] step 2: sent fd 7 to server-b via SCM_RIGHTS (+ t0); no TLS secrets or sequence numbers sent (kernel holds them)
[server-b] step 2: received fd 5; TCP_ULP="tls" (kTLS state lives in the kernel socket)
[server-b] step 3: FREEZE WINDOW (handover start -> first server-b echo) = 0.367 ms
[server-b] step 3: echoed "line 11" ... "line 20"
[client  ] step 4: sent TLS 1.3 KeyUpdate (rustls refresh_traffic_keys); client TX now uses new keys
[server-b] step 4: kernel delivered non-data record Handshake, 5 bytes: 18 00 00 01 01
[server-b] ERROR: recvmsg on kTLS socket failed after 10 echoes: EBADMSG: Not a data message (errno 74)
[client  ] ERROR: no echo for line 21 (server-b, after KeyUpdate): Connection reset by peer (os error 104)
[run     ] /proc/net/tls_stat after (non-zero): TlsTxSw=1 TlsRxSw=1 TlsDecryptError=1
SPIKE FAIL: client: no echo for line 21 (server-b, after KeyUpdate): Connection reset by peer ...
```

`TlsTxSw=1 TlsRxSw=1` show the kernel's software kTLS handled both directions.

## Findings

### Handover (steps 1–3): works

- A descriptor passed with SCM_RIGHTS keeps its kTLS TX and RX state, including record sequence numbers. The
  receiver reads and writes plaintext with plain syscalls and needs no TLS library.
- server-a can exit after the handover; the connection stays open because server-b holds the same open file.
- No plaintext may sit in a userspace buffer at handover. A real implementation must pass buffered bytes with the
  descriptor or hand over only at a quiescent point.
- O_NONBLOCK is a shared file-status flag; the receiver must set the mode it wants.

### Freeze window

Time from `t0` (server-a starts handover) to server-b's first echo, CLOCK_MONOTONIC in both processes.

| Run | Freeze window | Client RTT of line 11 |
|---|---|---|
| 1 | 0.367 ms | 0.370 ms |
| 2 | 0.248 ms | 0.273 ms |
| 3 | 0.132 ms | 0.141 ms |
| 4 | 0.069 ms | 0.117 ms |
| 5 | 0.100 ms | 0.117 ms |
| 6 | 0.069 ms | 0.075 ms |
| 7 | 0.238 ms | n/a |

Under 0.4 ms in all runs (steady-state RTT about 0.03–0.05 ms), well inside the 100 ms target. It is an upper bound:
it includes the client's reaction to echo 10 and the transit of line 11. Bytes arriving during the handover wait in
the kernel socket buffer and are not lost.

### KeyUpdate after handover (step 4): fails on 6.8

1. The client sends a KeyUpdate (`update_requested`) encrypted under the old key.
2. The kernel decrypts it with the old key and returns it as record type 22 (`18 00 00 01 01`). A plain `read()`
   returns `EIO` instead.
3. The kernel does not rekey. The next record, under the client's new key, fails authentication: `EBADMSG`,
   `TlsDecryptError` incremented, and kTLS RX cannot recover.
4. server-b exits with unread data, the kernel sends RST, the client sees `ECONNRESET`.

server-b also cannot honour `request_update = 1` (sending its own KeyUpdate), which needs the server traffic secret,
HKDF-Expand-Label, and a new `TLS_TX` key.

Not tested here: upstream kTLS gained TLS 1.3 rekey support later (6.14 cycle). There, RX pauses (`EKEYEXPIRED`)
until userspace installs the new key, but the kernel still does not derive it. The owning process must hold the
traffic secrets and run the key schedule, so a descriptor alone never survives a KeyUpdate on any kernel.

## Recommendation

- **GO for the mechanism**: kTLS plus SCM_RIGHTS works on the target kernel, the receiver needs no TLS state, the
  freeze window is under 1 ms, and the kernel keeps sequence numbers in step.
- **Decide KeyUpdate handling** (the shipped design takes option 2):
  1. **Accept the limitation (6.8 baseline)**: a received KeyUpdate on a handed-over connection ends it; detect
     the type-22 record and close cleanly instead of hitting `EBADMSG`. Peers rarely send KeyUpdate (rustls rekeys
     automatically only near the cipher's record limit). Document as a known limitation.
  2. **Full rekey support**: require kernel ≥ 6.14, pass current traffic secrets with the descriptor, and add a
     userspace KeyUpdate handler (HKDF-Expand-Label + `setsockopt(TLS_RX/TLS_TX)`). Must be validated on a 6.14+
     kernel, which this spike did not have.
- **Deployment prerequisite**: the `tls` module must be loaded on the host (`modprobe tls`, or listed in
  `/etc/modules-load.d/`). The harness preflight should check `/sys/module/tls` for hot reload.

## Deviations from the task description

- `SPIKE PASS` is not printed because step 4 fails as described; the spike prints `SPIKE FAIL: <reason>` and
  exits 1.
- server-b uses `recvmsg` with a `TLS_GET_RECORD_TYPE` cmsg buffer instead of bare `read` to show what the kernel
  does with the KeyUpdate record. That is a socket API, not TLS code; server-b holds no keys.
- `ktls` is built with the `tls12` feature (required to compile); the connection is TLS 1.3 only.
- The spike prints `/proc/net/tls_stat` before and after as evidence the kernel did the crypto.
