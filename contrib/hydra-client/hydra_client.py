#!/usr/bin/env python3
"""A demo client for the ``undernet.org/hydra`` IRC extension (ircu3, docs/design/hydra.md).

One logical session -- one nick, one set of channels -- is attached through several connections on
different servers. Exactly one connection, the *primary*, sends commands; the others are *standbys*
that receive the same traffic (the same ``msgid`` on every connection). When the primary's server is
split off or dies, the network promotes a standby and other users see no QUIT/JOIN.

Protocol flow, as this client drives it::

    every connection   TLS; CAP LS 302, NICK, USER
                       (the server offers undernet.org/hydra=standbys=<n> only over TLS)
                       CAP REQ :undernet.org/hydra sasl message-tags echo-message server-time
                               [+ undernet.org/resume, batch when offered]
                       AUTHENTICATE PLAIN ... 903          (SASL on every connection)
    primary            CAP END: the registration starts the Hydra session; right after the welcome
                       burst (376/422):  HYDRA SESSION <sid> <gen> <attach-id>
                                         HYDRA PRIMARY <gen>
                                         HYDRA TOKEN <gen> <token>
                                         HYDRA SERVERS [<host:port> ...]
                       or FAIL HYDRA <code> (an ordinary session); then JOIN #channel
    each standby       HYDRA ATTACH <sid> <token>, CAP END  (before CAP END; NICK/USER ignored)
                       ->  001..005 with the session's nick, JOIN/topic/NAMES burst,
                           HYDRA STANDBY <gen> <attach-id>
                       or  FAIL HYDRA <code> ... and the server closes the connection
    notifications      HYDRA PRIMARY <gen> (+ HYDRA TOKEN <gen> <token> after a promotion; after a
                                                 RESUME they follow HYDRA SESSION <sid> <gen>
                                                 <attach-id>, the first line after the resume batch)
                       HYDRA SERVERS [<host:port> ...]  (to the primary: where standbys should attach,
                                                 best first; re-sent when it changes)
                       HYDRA DETACHED <reason>  (this connection left the session; it closes;
                                                 SPLIT: a split cut the primary off, re-attach
                                                 once it heals; ISOLATED: this primary was cut
                                                 off and killed, a standby takes over)

What the client does with it:

- keeps a small model per connection (role, generation, nick, channels and members);
- prints one feed: every message once, deduplicated by ``msgid`` and tagged with the connection
  that delivered it first (lines without a ``msgid`` are shown from the primary only);
- prints migration events: STANDBY, PRIMARY (promotions with their generation), DETACHED;
- on ``HYDRA DETACHED ISOLATED`` treats that connection as lost at once (the server kills a primary
  that lost its lease, or whose server was cut off from the session's hubs, while a standby could
  be promoted elsewhere; lines it held are gone, at most once) and carries on through the standby
  the network promotes;
- queues outgoing lines while there is no usable primary (between losing one and the promotion of
  a standby) and sends them once a connection is ``HYDRA PRIMARY``;
- remembers every message it sent, and the connection it went out on, until its echo (``echo-message``,
  which every connection of a session has) arrives on any connection. At ``HYDRA PRIMARY`` it sends again,
  through the new primary, only those without an echo that went out on another connection which is now
  lost: those the old primary may have lost in a real failover. Nothing is sent again after a planned
  handoff (the old connection lives on and its echoes still arrive), a repeated ``HYDRA PRIMARY`` on the
  same connection, or a resume's replay. The server runs commands at most once and does not drop repeats,
  so a message the network ran whose echo had not reached any connection yet is then sent twice;
- keeps at most as many standbys as the server allows (the ``standbys=<n>`` value of the cap);
- **servers**: with one ``--servers`` entry (or ``--auto``) the standbys follow the server's ``HYDRA
  SERVERS`` advice: ``--standbys`` (default 1) standbys on the advised servers, tried in the advised
  order, a server that refuses or cannot be reached skipped (and retried with backoff while the advice
  still lists it; one the advice no longer lists is not retried). With several ``--servers`` entries
  the client attaches a standby on each of the others instead (the operator's override); the advice
  is shown either way, in its own yellow line;
- after a promotion, and whenever a server lost its connection, re-attaches a standby with the
  newest token, retrying with exponential backoff (1 s doubling to 30 s, with jitter; reset on
  success) until a server takes it (e.g. once a split heals; ``FAIL HYDRA NOT_REACHABLE`` and
  ``UNKNOWN_SESSION`` are such retries);
- sends a line to the channel every ``--say-every`` seconds; reads more from stdin
  (``/handoff [attach-id]``, ``/list``, ``/status``, ``/drop [server]``, ``/raw <line>``, ``/quit
  [reason]``, else text).

``undernet.org/resume`` (docs/design/resume.md, spec ``draft/resume-0.6``) is requested when offered.
Every connection gets a ``RESUME TOKEN``; the primary's is the session's (a promoted standby's
becomes it). When *every* connection is lost at once, the client
resumes the session with ``RESUME <token>`` -- sent after SASL, before ``CAP END`` -- on the server it
last had as primary, then on the others. ``FAIL RESUME INVALID_TOKEN`` moves on to the token of each
other connection in turn (a standby promoted just as everything dropped made its token the
session's, and its ``HYDRA PRIMARY`` was lost with it); once every token was refused the session is
gone. The new connection is the primary (``RESUME SUCCESS <nick>``, then the replay in a
batch). The first line after the batch tells what was resumed: ``HYDRA SESSION`` (then ``HYDRA
PRIMARY`` and a new token) for a Hydra session -- the session id is taken from it, so a client that
kept only its resume token can attach standbys again, and the others re-attach as standbys -- and
anything else for an ordinary session, which then goes on without standbys. Other users see no
QUIT/JOIN. ``/drop`` (stdin)
or ``--resume-test S`` (after S seconds) drops every connection without QUIT to show it; the test
path resumes on the second server. Without the cap all of this is skipped.

The session ends for good -- one yellow ``*** SESSION ENDED: ...`` line, no more re-attaching or
queueing, every connection closed -- on ``HYDRA DETACHED SESSION_ENDED`` on any connection, a ``KILL``
of our own nick, or an ``ERROR`` reporting ``Killed (...)``: the network ended the session (an operator
KILL ends every attachment).

On exit a ``SUMMARY key=value ...`` line reports counters; the exit status is 0 when the session
was alive until the end, 1 when it was lost, 2 on a setup error, 3 when the network ended it.

Only the Python 3 standard library is used. Run ``python3 -m unittest`` in this directory for the
unit tests of the parsing, negotiation and deduplication helpers.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import contextlib
import datetime
import os
import random
import select
import signal
import ssl
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

# Output colours (ANSI): raw IRC lines (both directions) by the connection's role, the client's own lines apart.
RAW_COLOR = "\x1b[36m"  # cyan: raw IRC on the primary (and before a role is known)
STANDBY_COLOR = "\x1b[35m"  # magenta: raw IRC on a standby
OWN_COLOR = "\x1b[1;33m"  # bold yellow
ADVICE_COLOR = "\x1b[33m"  # yellow: the server's HYDRA SERVERS advice, on its own line
RESET = "\x1b[0m"

HYDRA_CAP = "undernet.org/hydra"
# The IRCv3 draft's name of the same capability; accepted as well.
DRAFT_HYDRA_CAP = "draft/hydra"
RESUME_CAP = "undernet.org/resume"
# The batch type of a resume's replay.
RESUME_BATCH = "draft/resume-0.6"
# Requested whenever offered; hydra, sasl, message-tags and echo-message are required (hydra.md, "Capability").
REQUIRED_CAPS = (HYDRA_CAP, "sasl", "message-tags", "echo-message")
OPTIONAL_CAPS = ("server-time", RESUME_CAP, "batch")

# Re-attach backoff: first retry after REATTACH_MIN s, doubling up to REATTACH_MAX s, each delay scaled by a random
# factor in [1 - REATTACH_JITTER, 1 + REATTACH_JITTER] (at most REATTACH_MAX).
REATTACH_MIN = 1.0
REATTACH_MAX = 30.0
REATTACH_JITTER = 0.2
# Standbys the client keeps when it follows the server's advice (the server allows at most 3).
DEFAULT_STANDBYS = 1
MAX_STANDBYS = 3
# A session with no connection at all is lost once no PRIMARY arrived for this long.
SESSION_GRACE = 20.0
# How long one connection may take from TCP connect to its role (001, then HYDRA SESSION or HYDRA STANDBY).
HANDSHAKE_TIMEOUT = 30.0
# Resume attempts after every connection was lost: retry with backoff, give up after this long.
RESUME_GIVE_UP = 60.0
DEDUPE_CAPACITY = 4096
# Exit status when the network ended the session (KILL, HYDRA DETACHED SESSION_ENDED).
EXIT_ENDED = 3


# ---------------------------------------------------------------------------------------------
# Line and tag parsing (pure; unit tested)
# ---------------------------------------------------------------------------------------------

_TAG_UNESCAPES = {":": ";", "s": " ", "\\": "\\", "r": "\r", "n": "\n"}


def unescape_tag_value(value: str) -> str:
    """Undo IRCv3 message-tag value escaping (``\\:`` ``\\s`` ``\\\\`` ``\\r`` ``\\n``)."""
    out = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\":
            i += 1
            if i < len(value):
                out.append(_TAG_UNESCAPES.get(value[i], value[i]))
            # A lone trailing backslash is dropped.
        else:
            out.append(c)
        i += 1
    return "".join(out)


def parse_tags(raw: str) -> Dict[str, str]:
    """``a=1;b;c=x\\sy`` -> ``{"a": "1", "b": "", "c": "x y"}``; the last of duplicate keys wins."""
    tags: Dict[str, str] = {}
    for item in raw.split(";"):
        if not item:
            continue
        key, _, value = item.partition("=")
        tags[key] = unescape_tag_value(value)
    return tags


@dataclass
class Message:
    """One IRC line: ``@tags :prefix COMMAND params... :trailing``."""

    command: str
    params: List[str] = field(default_factory=list)
    prefix: Optional[str] = None
    tags: Dict[str, str] = field(default_factory=dict)
    # The first line after a resume's batch ended (set by the connection that read it).
    after_resume_batch: bool = False

    @property
    def nick(self) -> Optional[str]:
        """The nick of a ``nick!user@host`` prefix; ``None`` for a server prefix."""
        if self.prefix and "!" in self.prefix:
            return self.prefix.split("!", 1)[0]
        return None

    def param(self, i: int, default: str = "") -> str:
        return self.params[i] if i < len(self.params) else default


def parse_line(raw: str) -> Optional[Message]:
    """Parses one line (without CR/LF); ``None`` for an empty or command-less line."""
    rest = raw.rstrip("\r\n")
    tags: Dict[str, str] = {}
    if rest.startswith("@"):
        tag_part, _, rest = rest[1:].partition(" ")
        tags = parse_tags(tag_part)
        rest = rest.lstrip(" ")
    prefix = None
    if rest.startswith(":"):
        prefix, _, rest = rest[1:].partition(" ")
        rest = rest.lstrip(" ")
    params: List[str] = []
    while rest:
        if rest.startswith(":"):
            params.append(rest[1:])
            break
        word, _, rest = rest.partition(" ")
        rest = rest.lstrip(" ")
        if word:
            params.append(word)
    if not params:
        return None
    return Message(command=params[0].upper(), params=params[1:], prefix=prefix, tags=tags)


def format_line(command: str, *params: str) -> str:
    """Builds a line; the last parameter becomes trailing when it needs to be."""
    parts = [command]
    for i, p in enumerate(params):
        last = i == len(params) - 1
        if last and (p == "" or " " in p or p.startswith(":")):
            parts.append(":" + p)
        else:
            parts.append(p)
    return " ".join(parts)


# ---------------------------------------------------------------------------------------------
# Negotiation helpers (pure; unit tested)
# ---------------------------------------------------------------------------------------------


def cap_names(value: str) -> Set[str]:
    """The names of a ``CAP LS`` value: ``sasl=PLAIN,EXTERNAL batch`` -> ``{"sasl", "batch"}``."""
    return {c.split("=", 1)[0] for c in value.split() if c}


def hydra_name(offered: Set[str]) -> str:
    """The Hydra capability's name the server offers: the draft's if offered, else ircu3's."""
    return DRAFT_HYDRA_CAP if DRAFT_HYDRA_CAP in offered else HYDRA_CAP


def choose_caps(offered: Set[str]) -> Tuple[List[str], List[str]]:
    """``(request, missing)``: the caps to request, in a stable order, and the required ones the server
    does not offer (non-empty means this server cannot carry a Hydra session)."""
    wanted = [hydra_name(offered) if c == HYDRA_CAP else c for c in REQUIRED_CAPS]
    missing = [c for c in wanted if c not in offered]
    request = [c for c in wanted + list(OPTIONAL_CAPS) if c in offered]
    return request, missing


def hydra_standbys(ls_items: Sequence[str]) -> int:
    """The most standbys a session may have, from the Hydra cap's value among ``CAP LS 302`` items
    (``undernet.org/hydra=standbys=3``); 1 (the minimum every server allows) when it is not given."""
    for item in ls_items:
        name, _, value = item.partition("=")
        if name not in (HYDRA_CAP, DRAFT_HYDRA_CAP):
            continue
        for token in value.split(","):
            key, _, n = token.partition("=")
            if key == "standbys" and n.isdigit() and int(n) > 0:
                return int(n)
    return 1


def sasl_plain(account: str, password: str) -> str:
    """The ``AUTHENTICATE`` payload of SASL PLAIN: base64 of ``account NUL account NUL password``."""
    raw = f"{account}\0{account}\0{password}".encode()
    return base64.b64encode(raw).decode()


def parse_server(spec: str) -> Tuple[str, int]:
    """``host:port`` (or ``[v6]:port``) -> ``(host, port)``."""
    host, sep, port = spec.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError(f"expected host:port, got {spec!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def backoff(attempt: int, low: float = REATTACH_MIN, high: float = REATTACH_MAX) -> float:
    """Delay before retry number ``attempt`` (0-based): ``low * 2^attempt``, at most ``high``."""
    return min(high, low * (2 ** min(attempt, 30)))


def jittered(delay: float, rng: random.Random, jitter: float = REATTACH_JITTER, high: float = REATTACH_MAX) -> float:
    """``delay`` scaled by a random factor in ``[1 - jitter, 1 + jitter]``, at most ``high``: clients that lost the
    same server do not all come back at once."""
    return min(high, delay * rng.uniform(1.0 - jitter, 1.0 + jitter))


def killed_reason(text: str) -> str:
    """What ``Killed (...)`` encloses in an ``ERROR`` text (parentheses balanced):
    ``Closing Link: alice by leaf1 (Killed (*.testnet (bye)))`` -> ``*.testnet (bye)``."""
    start = text.find("Killed (")
    if start < 0:
        return ""
    i = start + len("Killed (")
    depth = 1
    for j in range(i, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[i:j]
    return text[i:]


def parse_advice(m: "Message") -> Optional[List[str]]:
    """The servers of a ``HYDRA SERVERS [<host:port> ...]`` line (best first, malformed entries dropped), else
    ``None``."""
    if m.command != "HYDRA" or m.param(0).upper() != "SERVERS":
        return None
    out = []
    for spec in m.params[1:]:
        try:
            out.append(server_label(parse_server(spec)))
        except ValueError:
            continue
    return out


class Backoff:
    """Per-server retry state for attaching: exponential backoff with jitter, reset on success."""

    def __init__(self, rng: Optional[random.Random] = None) -> None:
        self.rng = rng or random.Random()
        self._state: Dict[str, Tuple[int, float]] = {}

    def failed(self, label: str, now: float) -> float:
        """Records a failure on ``label`` at ``now``; returns the delay before it is tried again."""
        attempt = self._state.get(label, (0, 0.0))[0]
        delay = jittered(backoff(attempt), self.rng)
        self._state[label] = (attempt + 1, now + delay)
        return delay

    def succeeded(self, label: str) -> None:
        self._state.pop(label, None)

    def ready_at(self, label: str) -> float:
        """When ``label`` may be tried again (0: now)."""
        return self._state.get(label, (0, 0.0))[1]

    def attempts(self, label: str) -> int:
        return self._state.get(label, (0, 0.0))[0]


class Deduper:
    """Remembers the last ``capacity`` msgids; ``first(msgid)`` is True only the first time."""

    def __init__(self, capacity: int = DEDUPE_CAPACITY) -> None:
        self.capacity = capacity
        self._seen: "collections.OrderedDict[str, None]" = collections.OrderedDict()
        self.duplicates = 0

    def first(self, msgid: str) -> bool:
        if msgid in self._seen:
            self._seen.move_to_end(msgid)
            self.duplicates += 1
            return False
        self._seen[msgid] = None
        if len(self._seen) > self.capacity:
            self._seen.popitem(last=False)
        return True

    def __len__(self) -> int:
        return len(self._seen)


# ---------------------------------------------------------------------------------------------
# Per-connection model (pure; unit tested)
# ---------------------------------------------------------------------------------------------

# Roles of a connection.
CONNECTING = "connecting"
STANDBY = "standby"
PRIMARY = "primary"
DETACHED = "detached"
CLOSED = "closed"

# Commands shown in the feed.
FEED_COMMANDS = {"PRIVMSG", "NOTICE", "JOIN", "PART", "QUIT", "KICK", "NICK", "TOPIC", "MODE"}


def _fold(name: str) -> str:
    """rfc1459 case folding (the network's casemapping)."""
    return name.lower().replace("[", "{").replace("]", "}").replace("\\", "|").replace("~", "^")


class ConnModel:
    """What one connection knows: its Hydra role and the session as this connection sees it."""

    def __init__(self, nick: str) -> None:
        self.nick = nick
        self.role = CONNECTING
        self.generation: Optional[int] = None
        self.attach_id: Optional[str] = None
        # The reason of the ``HYDRA DETACHED`` this connection got, if any.
        self.detached_reason: Optional[str] = None
        # Folded channel name -> (display name, {folded nick: display nick}).
        self.channels: Dict[str, Tuple[str, Dict[str, str]]] = {}
        self._names: Dict[str, Dict[str, str]] = {}

    def members(self, channel: str) -> List[str]:
        entry = self.channels.get(_fold(channel))
        return sorted(entry[1].values(), key=_fold) if entry else []

    def comparable(self) -> Dict[str, List[str]]:
        """Channels and sorted members, to compare the mirror between connections."""
        return {k: sorted(_fold(n) for n in v[1]) for k, v in self.channels.items()}

    def apply(self, m: Message) -> None:
        cmd = m.command
        if cmd == "001" and m.params:
            self.nick = m.params[0]
        elif cmd == "HYDRA":
            self._apply_hydra(m)
        elif cmd == "JOIN" and m.nick and m.params:
            chan = m.params[0]
            if _fold(m.nick) == _fold(self.nick):
                self.channels[_fold(chan)] = (chan, {})
            entry = self.channels.get(_fold(chan))
            if entry is not None:
                entry[1][_fold(m.nick)] = m.nick
        elif cmd == "PART" and m.nick and m.params:
            self._leave(m.params[0], m.nick)
        elif cmd == "KICK" and len(m.params) >= 2:
            self._leave(m.params[0], m.params[1])
        elif cmd == "QUIT" and m.nick:
            for _, members in self.channels.values():
                members.pop(_fold(m.nick), None)
        elif cmd == "NICK" and m.nick and m.params:
            old, new = m.nick, m.params[0]
            if _fold(old) == _fold(self.nick):
                self.nick = new
            for _, members in self.channels.values():
                if members.pop(_fold(old), None) is not None:
                    members[_fold(new)] = new
        elif cmd == "353" and len(m.params) >= 4:
            names = self._names.setdefault(_fold(m.params[2]), {})
            for n in m.params[3].split():
                bare = n.lstrip("@+%&~")
                names[_fold(bare)] = bare
        elif cmd == "366" and len(m.params) >= 2:
            chan = m.params[1]
            names = self._names.pop(_fold(chan), {})
            entry = self.channels.get(_fold(chan))
            if entry is not None:
                entry[1].clear()
                entry[1].update(names)

    def _leave(self, chan: str, nick: str) -> None:
        if _fold(nick) == _fold(self.nick):
            self.channels.pop(_fold(chan), None)
            return
        entry = self.channels.get(_fold(chan))
        if entry is not None:
            entry[1].pop(_fold(nick), None)

    def _apply_hydra(self, m: Message) -> None:
        sub = m.param(0).upper()
        if sub == "SESSION" and len(m.params) >= 4:
            self.role = PRIMARY
            self.generation = _int(m.params[2])
            self.attach_id = m.params[3]
        elif sub == "STANDBY" and len(m.params) >= 3:
            self.role = STANDBY
            self.generation = _int(m.params[1])
            self.attach_id = m.params[2]
        elif sub == "PRIMARY" and len(m.params) >= 2:
            self.role = PRIMARY
            self.generation = _int(m.params[1])
        elif sub == "DETACHED":
            self.role = DETACHED
            self.detached_reason = m.param(1)


def _int(s: str) -> Optional[int]:
    try:
        return int(s)
    except ValueError:
        return None


def feed_text(m: Message) -> Optional[str]:
    """The feed rendering of a message, or ``None`` if the feed does not show it."""
    who = m.nick or m.prefix or "?"
    c = m.command
    if c == "PRIVMSG" and len(m.params) >= 2:
        return f"{m.params[0]} <{who}> {m.params[1]}"
    if c == "NOTICE" and len(m.params) >= 2:
        return f"{m.params[0]} -{who}- {m.params[1]}"
    if c == "JOIN" and m.params:
        return f"{m.params[0]} --> {who} joined"
    if c == "PART" and m.params:
        return f"{m.params[0]} <-- {who} left ({m.param(1)})"
    if c == "QUIT":
        return f"<-- {who} quit ({m.param(0)})"
    if c == "KICK" and len(m.params) >= 2:
        return f"{m.params[0]} <-- {m.params[1]} kicked by {who} ({m.param(2)})"
    if c == "NICK" and m.params:
        return f"{who} is now {m.params[0]}"
    if c == "TOPIC" and len(m.params) >= 2:
        return f"{m.params[0]} topic by {who}: {m.params[1]}"
    if c == "MODE" and len(m.params) >= 2:
        return f"{m.params[0]} mode {' '.join(m.params[1:])} by {who}"
    return None


# ---------------------------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------------------------


class HydraFail(Exception):
    """``FAIL HYDRA <code>``, or a handshake that cannot go on."""

    def __init__(self, code: str, text: str = "") -> None:
        super().__init__(f"{code} {text}".strip())
        self.code = code


@dataclass
class Settings:
    servers: List[Tuple[str, int]]
    account: str
    password: str
    nick: str
    channel: str
    tls: bool
    cafile: Optional[str]
    insecure: bool
    say_every: float
    duration: float
    verbose: bool
    # Drop every connection after this many seconds and resume (0: never).
    resume_test: float = 0.0
    # Colour the output: raw IRC traffic in one colour, the client's own lines in another. None: when the output is
    # a terminal and NO_COLOR is unset.
    color: Optional[bool] = None
    # Follow the server's HYDRA SERVERS advice for standbys (one --servers entry, or --auto); else attach a standby on
    # every other --servers entry.
    auto: bool = False
    # Standbys kept when following the advice.
    standbys: int = DEFAULT_STANDBYS


def server_label(server: Tuple[str, int]) -> str:
    return f"{server[0]}:{server[1]}"


def write_blocking(out, text: str) -> None:
    """Writes ``text`` to ``out`` completely, even when its file descriptor is non-blocking."""
    try:
        fd = out.fileno()
    except (AttributeError, OSError, ValueError):
        print(text, end="", file=out, flush=True)
        return
    with contextlib.suppress(BlockingIOError):
        out.flush()
    data = text.encode("utf-8", errors="replace")
    while data:
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:
            select.select([], [fd], [], 1.0)


class Connection:
    """One socket to one server: handshake, a reader feeding the client, and a writer."""

    def __init__(self, client: "HydraClient", server: Tuple[str, int], label: str, purpose: str = PRIMARY) -> None:
        self.client = client
        # The role this connection's raw lines are coloured by: what it was opened for (``PRIMARY`` or ``STANDBY``)
        # until the server names its role, then its last named role (a promotion turns a standby primary; a
        # detached or closed connection keeps its last colour).
        self.shown_role = purpose
        self.server = server
        self.label = label
        self.model = ConnModel(client.s.nick)
        self.caps: Set[str] = set()
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.task: Optional[asyncio.Task] = None
        self.closed = asyncio.Event()
        self.close_reason = ""
        # This connection's resume token (``RESUME TOKEN``), if it negotiated undernet.org/resume.
        self.resume_token: Optional[str] = None
        # Lines the handshake waits for (the reader puts every line here until the role is known).
        self._inbox: "asyncio.Queue[Optional[Message]]" = asyncio.Queue()
        self._handshaking = True
        # A RESUME made this connection the primary; its HYDRA PRIMARY (after the replay) is no promotion.
        self.resumed = False
        # The reference of the resume batch (``draft/resume-0.6``) open on this connection, and whether it has just
        # ended: the next line tells whether the resumed session is a Hydra session.
        self.resume_batch: Optional[str] = None
        self._resume_batch_ended = False

    @property
    def role(self) -> str:
        return self.model.role

    def raw_role(self) -> str:
        """The role a raw line on this connection is coloured by (``shown_role``)."""
        if self.model.role in (PRIMARY, STANDBY):
            self.shown_role = self.model.role
        return self.shown_role

    def send(self, line: str) -> None:
        if self.writer is None or self.writer.is_closing():
            raise ConnectionError(f"{self.label}: not connected")
        if self.client.s.verbose:
            self.client.raw(self.label, ">>", line, self.raw_role())
        self.writer.write((line + "\r\n").encode())

    async def open(self) -> None:
        host, port = self.server
        context = None
        if self.client.s.tls:
            context = ssl.create_default_context(cafile=self.client.s.cafile)
            if self.client.s.insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
        self.reader, self.writer = await asyncio.open_connection(
            host, port, ssl=context, server_hostname=host if context else None
        )
        self.task = asyncio.ensure_future(self._read_loop())

    async def _read_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                raw = await self.reader.readline()
                if not raw:
                    self.close_reason = self.close_reason or "connection closed by the server"
                    break
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if self.client.s.verbose:
                    self.client.raw(self.label, "<<", text, self.raw_role())
                m = parse_line(text)
                if m is None:
                    continue
                self._track_resume_batch(m)
                if m.command == "PING":
                    with contextlib.suppress(ConnectionError):
                        self.send(format_line("PONG", m.param(0)))
                    if not m.after_resume_batch:
                        continue
                if m.command == "ERROR":
                    self.close_reason = f"ERROR {m.param(0)}"
                self.model.apply(m)
                if self._handshaking:
                    self._inbox.put_nowait(m)
                else:
                    self.client.on_message(self, m)
        except (ConnectionError, OSError, ssl.SSLError) as e:
            self.close_reason = self.close_reason or f"{type(e).__name__}: {e}"
        finally:
            self.model.role = DETACHED if self.model.role == DETACHED else CLOSED
            self._inbox.put_nowait(None)
            self.closed.set()
            if self.writer is not None:
                self.writer.close()
            if not self._handshaking:
                self.client.on_closed(self)

    def _track_resume_batch(self, m: Message) -> None:
        """Marks the first line after this connection's resume batch (``after_resume_batch``)."""
        if self._resume_batch_ended:
            self._resume_batch_ended = False
            m.after_resume_batch = True
        elif m.command == "BATCH" and m.param(0).startswith("+") and m.param(1) == RESUME_BATCH:
            self.resume_batch = m.param(0)[1:]
        elif m.command == "BATCH" and self.resume_batch is not None and m.param(0) == "-" + self.resume_batch:
            self.resume_batch = None
            self._resume_batch_ended = True

    async def expect(self, pred: Callable[[Message], bool], timeout: float) -> Message:
        """The next handshake line matching ``pred``; FAIL/ERROR/close raise ``HydraFail``."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise HydraFail("TIMEOUT", "no answer from the server")
            try:
                m = await asyncio.wait_for(self._inbox.get(), left)
            except asyncio.TimeoutError:
                raise HydraFail("TIMEOUT", "no answer from the server") from None
            if m is None:
                raise HydraFail("CLOSED", self.close_reason)
            if pred(m):
                return m
            if m.command == "FAIL" and m.param(0) == "HYDRA":
                raise HydraFail(m.param(1), m.params[-1] if len(m.params) > 2 else "")
            if m.command in ("904", "905", "906", "902"):
                raise HydraFail("SASL_FAILED", m.params[-1] if m.params else "")
            if m.command in ("432", "433", "436", "437", "465"):
                raise HydraFail("NICK_REFUSED", " ".join(m.params))
            self._handshake_line(m)

    def _handshake_line(self, m: Message) -> None:
        """Lines during the handshake that matter later (a RESUME token)."""
        if m.command == "RESUME" and m.param(0).upper() == "TOKEN" and len(m.params) >= 2:
            self.resume_token = m.params[1]
            self.client.event(self.label, "resume token stored")
            if self.role == PRIMARY:
                self.client.resume_token = self.resume_token

    def finish_handshake(self) -> None:
        """From now on every line goes to the client; drains what queued up meanwhile."""
        self._handshaking = False
        while not self._inbox.empty():
            m = self._inbox.get_nowait()
            if m is not None:
                self.client.on_message(self, m)
        if self.closed.is_set():
            self.client.on_closed(self)

    async def negotiate(self, attach: Optional[Tuple[str, str]], resume: Optional[str] = None) -> None:
        """CAP LS/REQ and SASL PLAIN; with ``attach`` = (session, token) also ``HYDRA ATTACH``, with
        ``resume`` = a resume token ``RESUME <token>`` (``RESUME SUCCESS`` expected, else ``HydraFail``
        with ``RESUME_<code>``). Ends with ``CAP END`` and waits for ``001``."""
        s = self.client.s
        self.send("CAP LS 302")
        self.send(format_line("NICK", s.nick))
        self.send(format_line("USER", s.nick, "0", "*", "ircu3 hydra demo client"))
        offered: Set[str] = set()
        items: List[str] = []
        while True:
            m = await self.expect(lambda m: m.command == "CAP" and m.param(1) == "LS", HANDSHAKE_TIMEOUT)
            offered |= cap_names(m.params[-1])
            items.extend(m.params[-1].split())
            if not (len(m.params) >= 4 and m.params[2] == "*"):
                break
        request, missing = choose_caps(offered)
        if missing:
            hint = " (Hydra is offered only over TLS)" if not s.tls else ""
            raise HydraFail("NEED_CAPS", f"server does not offer {' '.join(missing)}{hint}")
        self.client.standby_limit = hydra_standbys(items)
        self.send(format_line("CAP", "REQ", " ".join(request)))
        m = await self.expect(lambda m: m.command == "CAP" and m.param(1) in ("ACK", "NAK"), HANDSHAKE_TIMEOUT)
        if m.param(1) != "ACK":
            raise HydraFail("NEED_CAPS", f"server refused {m.params[-1]}")
        self.caps = cap_names(m.params[-1])
        self.send("AUTHENTICATE PLAIN")
        await self.expect(lambda m: m.command == "AUTHENTICATE", HANDSHAKE_TIMEOUT)
        self.send(format_line("AUTHENTICATE", sasl_plain(s.account, s.password)))
        await self.expect(lambda m: m.command == "903", HANDSHAKE_TIMEOUT)
        if attach is not None:
            self.send(format_line("HYDRA", "ATTACH", attach[0], attach[1]))
        if resume is not None:
            if RESUME_CAP not in self.caps:
                raise HydraFail("RESUME_UNAVAILABLE", "the server does not offer undernet.org/resume")
            self.send(format_line("RESUME", resume))
            m = await self.expect(
                lambda m: (m.command == "RESUME" and m.param(0).upper() == "SUCCESS")
                or (m.command == "FAIL" and m.param(0) == "RESUME"),
                HANDSHAKE_TIMEOUT,
            )
            if m.command == "FAIL":
                raise HydraFail("RESUME_" + m.param(1), m.params[-1] if len(m.params) > 2 else "")
            self.model.nick = m.param(1, self.model.nick)
            self.model.role = PRIMARY
            # HYDRA PRIMARY and the new token follow the end of the resume batch.
            self.resumed = True
        self.send("CAP END")
        await self.expect(lambda m: m.command == "001", HANDSHAKE_TIMEOUT)

    def close(self) -> None:
        if self.writer is not None and not self.writer.is_closing():
            self.writer.close()


# ---------------------------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------------------------


class HydraClient:
    def __init__(self, settings: Settings, out=None) -> None:
        self.s = settings
        self.out = out or sys.stdout
        self.labels = [server_label(sv) for sv in settings.servers]
        # Every server the client knows (``--servers`` and the advised ones), by label.
        self.addrs: Dict[str, Tuple[str, int]] = {server_label(sv): sv for sv in settings.servers}
        # The latest HYDRA SERVERS advice (labels, best first); None before the first.
        self.advice: Optional[List[str]] = None
        self.backoff = Backoff()
        # Wakes the advice loop (new advice, a token, a closed connection).
        self.wake = asyncio.Event()
        self.advising = False
        self.conns: Dict[str, Connection] = {}
        self.session: Optional[str] = None
        self.token: Optional[str] = None
        self.token_generation: Optional[int] = None
        self.resume_token: Optional[str] = None
        self.dedupe = Deduper()
        self.queue: "collections.deque[str]" = collections.deque()
        self.reattaching: Set[str] = set()
        self.stop = asyncio.Event()
        self.lost_since: Optional[float] = None
        self.quit_sent = False
        self.counters = collections.Counter()
        self.promotions: List[str] = []
        # The most standbys the server allows (the Hydra cap's ``standbys`` value).
        self.standby_limit = MAX_STANDBYS
        # Messages sent (``PRIVMSG``/``NOTICE`` lines) whose echo no connection has shown yet, oldest first.
        # Sent messages without an echo yet: (target, text, line, the connection it went out on).
        self.unechoed: "collections.deque[Tuple[str, str, str, Connection]]" = collections.deque()
        self.tasks: Set[asyncio.Task] = set()
        # A resume after every connection was lost is in progress; where to try first.
        self.resuming = False
        self.resume_prefer: Optional[str] = None
        self.last_primary: Optional[str] = None
        # Why the network ended the session (terminal), if it did.
        self.ended: Optional[str] = None

    def spawn(self, coro) -> asyncio.Task:
        """Runs ``coro`` as a task that ``shutdown`` cancels."""
        task = asyncio.ensure_future(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    async def shutdown(self) -> None:
        """Stops every loop and closes every connection."""
        self.stop.set()
        tasks = list(self.tasks)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for c in self.conns.values():
            c.close()

    # -- output -------------------------------------------------------------------------------

    def colored(self) -> bool:
        """Whether output gets ANSI colours (``--color``/``--no-color``, else a terminal without NO_COLOR)."""
        if self.s.color is not None:
            return self.s.color
        isatty = getattr(self.out, "isatty", None)
        return bool(isatty and isatty()) and not os.environ.get("NO_COLOR")

    def log(self, label: str, text: str, when: Optional[str] = None) -> None:
        """One of the client's own lines (what it understood, decided or did): ``OWN_COLOR``."""
        self._print(label, text, OWN_COLOR, when)

    def raw(self, label: str, direction: str, text: str, role: str = "") -> None:
        """One raw IRC line sent (``>>``) or received (``<<``) on a connection: ``STANDBY_COLOR`` on a standby,
        ``RAW_COLOR`` otherwise (the primary, or a connection whose role is not known yet)."""
        color = STANDBY_COLOR if role == STANDBY else RAW_COLOR
        self._print(label, f"{direction} {text}", color, None)

    def _print(self, label: str, text: str, color: str, when: Optional[str]) -> None:
        stamp = when or time.strftime("%H:%M:%S")
        line = f"{stamp} [{label}] {text}"
        if self.colored():
            line = f"{color}{line}{RESET}"
        self.write_out(line)

    def write_out(self, text: str) -> None:
        """Writes one line to ``out``, waiting while a terminal is full. Reading stdin through asyncio makes the
        terminal non-blocking, and stdout shares it, so a plain ``print`` can raise ``BlockingIOError`` on a burst of
        output; that must not end a connection."""
        write_blocking(self.out, text + "\n")

    def event(self, label: str, text: str) -> None:
        self.log(label, f"*** {text}")

    def advice_line(self, label: str, servers: List[str]) -> None:
        """The server's ``HYDRA SERVERS`` advice, on its own line in ``ADVICE_COLOR``."""
        listed = " ".join(servers) if servers else "(none)"
        use = "followed" if self.s.auto else "shown only: --servers overrides"
        self._print(label, f"*** HYDRA SERVERS advice: {listed} ({use})", ADVICE_COLOR, None)

    # -- state --------------------------------------------------------------------------------

    def primary(self) -> Optional[Connection]:
        """The connection that may send now (``PRIMARY``), if any; of several (an old primary cut off on a leaf that
        has not been killed yet), the one of the highest generation."""
        best = None
        for c in self.conns.values():
            if c.role == PRIMARY and not c.closed.is_set():
                if best is None or (c.model.generation or 0) > (best.model.generation or 0):
                    best = c
        return best

    def live(self) -> List[Connection]:
        return [c for c in self.conns.values() if not c.closed.is_set()]

    # -- sending ------------------------------------------------------------------------------

    def command(self, line: str) -> None:
        """Sends ``line`` through the primary, or queues it until there is one."""
        if self.ended is not None:
            return
        p = self.primary()
        if p is None:
            self.queue.append(line)
            self.counters["queued"] += 1
            self.event("client", f"queued (no primary): {line}")
            return
        self._send_on(p, line)

    def _send_on(self, conn: Connection, line: str) -> None:
        try:
            conn.send(line)
        except ConnectionError:
            self.queue.append(line)
            self.counters["queued"] += 1
            return
        self.counters["sent"] += 1
        m = parse_line(line)
        if m is not None and m.command in ("PRIVMSG", "NOTICE") and len(m.params) >= 2:
            self.unechoed.append((_fold(m.params[0]), m.params[1], line, conn))
        if m is not None and m.command == "PRIVMSG" and len(m.params) >= 2:
            self.log(conn.label, f"{m.params[0]} <{conn.model.nick}> {m.params[1]}")

    def echoed(self, conn: Connection, m: Message) -> None:
        """An echo of a message we sent arrived (on any connection): it ran, never send it again."""
        if not (m.command in ("PRIVMSG", "NOTICE") and m.nick and len(m.params) >= 2):
            return
        if _fold(m.nick) != _fold(conn.model.nick):
            return
        key = (_fold(m.params[0]), m.params[1])
        for i, (target, text, _, _) in enumerate(self.unechoed):
            if (target, text) == key:
                del self.unechoed[i]
                return

    def resend_unechoed(self, conn: Connection) -> None:
        """At ``HYDRA PRIMARY`` on ``conn``: a message still without an echo that went out on another connection,
        now lost, may have been lost with it in the failover; send it again through the new primary. One sent on
        ``conn`` itself, or on a connection still open (a planned handoff), is not: its echo is still to come."""
        lost = [e for e in self.unechoed if e[3] is not conn and e[3].closed.is_set()]
        if not lost:
            return
        self.unechoed = collections.deque(e for e in self.unechoed if not (e[3] is not conn and e[3].closed.is_set()))
        for _, _, line, _ in lost:
            self.counters["resent"] += 1
            self.event(conn.label, f"resent (no echo seen): {line}")
            self._send_on(conn, line)

    def flush_queue(self) -> None:
        p = self.primary()
        while p is not None and self.queue:
            self.counters["flushed"] += 1
            self._send_on(p, self.queue.popleft())

    def say(self, text: str) -> None:
        self.command(format_line("PRIVMSG", self.s.channel, text))

    # -- incoming -----------------------------------------------------------------------------

    def end_session(self, why: str) -> None:
        """The network ended the session (terminal): one line, no re-attach or queueing, every connection closed."""
        if self.ended is not None or self.quit_sent:
            # Our own QUIT ends the session too: the standbys' SESSION_ENDED that follows is expected.
            return
        self.ended = why
        self.counters["ended"] = 1
        self.event("client", f"SESSION ENDED: {why}")
        self.queue.clear()
        # The connections are detached already: no QUIT.
        self.quit_sent = True
        self.stop.set()
        for c in self.conns.values():
            c.close()

    def on_message(self, conn: Connection, m: Message) -> None:
        if m.after_resume_batch:
            self.on_resumed_kind(conn, m.command == "HYDRA" and m.param(0).upper() == "SESSION")
        if m.command == "KILL" and m.params and _fold(m.param(0)) == _fold(conn.model.nick):
            who = m.nick or m.prefix or "?"
            self.end_session(f"killed by {who} ({m.param(1)})")
            return
        if m.command == "ERROR" and "Killed (" in m.param(0):
            self.end_session(f"killed ({killed_reason(m.param(0))})")
            return
        if m.command == "HYDRA":
            self.on_hydra(conn, m)
            return
        if m.command == "FAIL":
            self.event(conn.label, f"FAIL {' '.join(m.params)}")
            return
        if m.command == "RESUME":
            conn._handshake_line(m)
            return
        if m.command == "ERROR":
            return
        text = feed_text(m) if m.command in FEED_COMMANDS else None
        if text is None:
            return
        msgid = m.tags.get("msgid")
        if msgid:
            if not self.dedupe.first(msgid):
                return
            self.echoed(conn, m)
        elif conn is not self.primary():
            # Without a msgid only the primary's copy is shown.
            return
        self.counters["feed"] += 1
        self.log(conn.label, text, when=_feed_time(m))

    def on_resumed_kind(self, conn: Connection, hydra: bool) -> None:
        """The first line after a resume's batch: ``HYDRA SESSION`` if the resumed session is a Hydra session (the
        server sends it before anything else), any other line if it is an ordinary session, which goes on without
        standbys."""
        if hydra:
            self.event(conn.label, "the resumed session is a Hydra session")
            return
        conn.resumed = False
        self.session = None
        self.token = None
        self.token_generation = None
        self.counters["resumed_plain"] += 1
        self.event(conn.label, "the resumed session is not a Hydra session: going on without standbys")
        self.resend_unechoed(conn)
        self.flush_queue()

    def on_hydra(self, conn: Connection, m: Message) -> None:
        sub = m.param(0).upper()
        if sub == "TOKEN" and len(m.params) >= 3:
            self.token_generation = _int(m.params[1])
            self.token = m.params[2]
            shown = self.token if self.s.verbose else self.token[:10] + "..."
            self.event(conn.label, f"token for generation {m.params[1]}: {shown}")
            self.schedule_reattach()
        elif sub == "SERVERS":
            self.on_advice(conn, parse_advice(m) or [])
        elif sub == "PRIMARY":
            gen = m.param(1)
            # The new primary's resume token is the session's now.
            if conn.resume_token:
                self.resume_token = conn.resume_token
            self.last_primary = conn.label
            if conn.resumed:
                # The role a RESUME gave, announced after the replay.
                conn.resumed = False
                self.event(conn.label, f"PRIMARY after the resume, generation {gen}")
            elif self.promotions and self.promotions[-1] == f"{conn.label}@g{gen}":
                self.event(conn.label, f"PRIMARY again, generation {gen} (resumed)")
                self.counters["resumed"] += 1
            else:
                self.promotions.append(f"{conn.label}@g{gen}")
                self.event(conn.label, f"PRIMARY: promoted, generation {gen}")
                self.counters["promotions"] += 1
            self.lost_since = None
            self.resend_unechoed(conn)
            self.flush_queue()
        elif sub == "STANDBY":
            self.event(conn.label, f"STANDBY generation {m.param(1)} attach {m.param(2)}")
        elif sub == "DETACHED" and m.param(1).upper() == "SESSION_ENDED":
            self.counters["detached"] += 1
            self.end_session("session ended")
        elif sub == "DETACHED" and m.param(1).upper() == "ISOLATED":
            # This primary was cut off (its lease lost past the grace, or its server's side holds no hub of the
            # session while a standby is outside): the connection is lost, a standby takes over.
            self.counters["detached"] += 1
            self.counters["isolated"] += 1
            self.event(conn.label, "DETACHED ISOLATED: primary cut off, continuing through a standby")
            conn.close()
        elif sub == "DETACHED":
            self.counters["detached"] += 1
            self.event(conn.label, f"DETACHED {m.param(1)}")
        elif sub == "SESSION" and len(m.params) >= 4:
            # After a RESUME (before its HYDRA PRIMARY) as at the start: the session to attach standbys to, which a
            # client that lost its state learns again here.
            self.session = m.params[1]
            self.event(conn.label, f"SESSION {self.session} generation {m.params[2]} attach {m.params[3]}")
            self.schedule_reattach()
        elif sub in ("LIST", "LISTEND", "SESSION"):
            self.event(conn.label, f"HYDRA {' '.join(m.params)}")
        else:
            self.event(conn.label, f"HYDRA {' '.join(m.params)}")

    def on_closed(self, conn: Connection) -> None:
        if self.conns.get(conn.label) is not conn:
            return
        self.event(conn.label, f"connection closed ({conn.close_reason or 'no reason'})")
        if self.stop.is_set() or self.quit_sent or self.ended is not None:
            return
        if not self.live() and self.lost_since is None:
            self.lost_since = time.monotonic()
        if not self.live():
            self.schedule_resume()
        self.schedule_reattach()

    def on_advice(self, conn: Connection, servers: List[str]) -> None:
        """``HYDRA SERVERS``: the servers the primary's server suggests for standbys (only a primary is advised)."""
        self.counters["advice"] += 1
        self.advice_line(conn.label, servers)
        self.advice = servers
        if not self.s.auto:
            return
        for label in servers:
            if label not in self.addrs:
                self.addrs[label] = parse_server(label)
            if label not in self.labels:
                self.labels.append(label)
        self.schedule_reattach()

    # -- attaching ----------------------------------------------------------------------------

    async def start_primary(self) -> None:
        label = self.labels[0]
        conn = Connection(self, self.addrs[label], label)
        self.conns[label] = conn
        await conn.open()
        await conn.negotiate(None)
        self.event(label, f"registered as {conn.model.nick} (caps: {' '.join(sorted(conn.caps))})")
        # The registration started the session: its lines follow the welcome burst (a FAIL HYDRA there raises).
        m = await conn.expect(lambda m: m.command == "HYDRA" and m.param(0) == "SESSION", HANDSHAKE_TIMEOUT)
        self.session = m.param(1)
        t = await conn.expect(lambda m: m.command == "HYDRA" and m.param(0) == "TOKEN", HANDSHAKE_TIMEOUT)
        self.token_generation = _int(t.param(1))
        self.token = t.param(2)
        self.promotions.append(f"{label}@g{m.param(2)}")
        self.last_primary = label
        self.resume_token = conn.resume_token
        self.event(label, f"PRIMARY: session {self.session} generation {m.param(2)} attach {m.param(3)}")
        conn.send(format_line("JOIN", self.s.channel))
        conn.finish_handshake()

    async def attach(self, label: str) -> None:
        """One attach attempt of a standby on server ``label``; raises ``HydraFail`` on refusal."""
        assert self.session is not None and self.token is not None
        conn = Connection(self, self.addrs[label], label, purpose=STANDBY)
        try:
            await conn.open()
            await conn.negotiate((self.session, self.token))
            await conn.expect(lambda m: m.command == "HYDRA" and m.param(0) == "STANDBY", HANDSHAKE_TIMEOUT)
        except BaseException:
            conn.close()
            raise
        self.conns[label] = conn
        self.counters["attached"] += 1
        self.event(label, f"STANDBY: attached, generation {conn.model.generation} attach {conn.model.attach_id}")
        conn.finish_handshake()

    # -- resuming (every connection lost) ------------------------------------------------------

    def schedule_resume(self) -> None:
        """Starts the resume loop when every connection is gone and the session has a resume token."""
        if self.resume_token is None or self.resuming or self.stop.is_set() or self.quit_sent:
            return
        self.resuming = True
        self.spawn(self._resume_loop())

    def resume_order(self) -> List[str]:
        """Servers to resume on: the preferred one (the test path's), else the last primary's, then the rest."""
        first = self.resume_prefer or self.last_primary or self.labels[0]
        return [first] + [x for x in self.labels if x != first]

    def resume_tokens(self) -> List[Tuple[str, str]]:
        """The tokens to resume with, as (token, the server whose connection got it): the session's first, then those of
        the other connections. A standby the server promoted after the client lost it made its own token the session's,
        and the ``HYDRA PRIMARY`` that would have told the client never arrived: when every connection drops at once,
        the primary's server can still hand off to a standby whose server has not noticed its loss yet."""
        tokens: List[Tuple[str, str]] = []
        if self.resume_token is not None:
            tokens.append((self.resume_token, self.last_primary or "-"))
        for label, c in self.conns.items():
            if c.resume_token is not None and all(c.resume_token != t for t, _ in tokens):
                tokens.append((c.resume_token, label))
        return tokens

    async def resume(self, label: str, token: Optional[str] = None) -> None:
        """One resume attempt on server ``label`` with ``token`` (default: the session's); raises ``HydraFail`` on
        refusal."""
        token = token if token is not None else self.resume_token
        assert token is not None
        conn = Connection(self, self.addrs[label], label)
        try:
            await conn.open()
            await conn.negotiate(None, resume=token)
        except BaseException:
            conn.close()
            raise
        self.conns[label] = conn
        self.counters["resumes"] += 1
        self.last_primary = label
        if conn.resume_token:
            self.resume_token = conn.resume_token
        self.lost_since = None
        self.event(label, f"RESUMED: session resumed as {conn.model.nick}")
        conn.finish_handshake()
        # The queue and the messages lost with the old connection are sent once the resumed session's kind is known:
        # at its HYDRA PRIMARY, or at the first line after the replay of an ordinary session. Sending them here, before
        # the replay's echoes, would send some twice.
        self.schedule_reattach()

    async def _resume_loop(self) -> None:
        attempt = 0
        started = time.monotonic()
        # Taken before the first attempt: a successful resume replaces the connection it was made on.
        tokens = self.resume_tokens()
        current = 0
        try:
            while not self.stop.is_set() and not self.quit_sent:
                if self.live():
                    return
                for label in self.resume_order():
                    while True:
                        try:
                            await self.resume(label, tokens[current][0])
                            return
                        except HydraFail as e:
                            self.counters["resume_failures"] += 1
                            self.event(label, f"resume failed: {e}")
                            if e.code != "RESUME_INVALID_TOKEN":
                                break
                            # The state is the same on every server: a token one refuses is refused everywhere.
                            current += 1
                            if current >= len(tokens):
                                self.event("client", "the session cannot be resumed (token not valid)")
                                return
                            self.event(
                                "client",
                                f"trying the token of the connection to {tokens[current][1]} (a standby promoted"
                                " after the drop makes its token the session's)",
                            )
                        except (OSError, ssl.SSLError) as e:
                            self.counters["resume_failures"] += 1
                            self.event(label, f"cannot connect to resume: {e}")
                            break
                if time.monotonic() - started > RESUME_GIVE_UP:
                    return
                await asyncio.sleep(backoff(attempt))
                attempt += 1
        finally:
            self.resuming = False

    def drop_all(self) -> None:
        """Drops every connection at once, without QUIT (as a lost network would): the resume test."""
        self.event("client", "dropping every connection (no QUIT) to resume")
        self.counters["drops"] += 1
        for c in list(self.conns.values()):
            if c.writer is not None and not c.writer.is_closing():
                c.writer.transport.abort()

    async def resume_test(self, after: float) -> None:
        await asyncio.sleep(after)
        if self.stop.is_set() or self.quit_sent:
            return
        if len(self.labels) > 1:
            self.resume_prefer = self.labels[1]
        self.drop_all()

    def schedule_reattach(self) -> None:
        """Starts a re-attach loop for every server without a live connection; when following the advice, the one
        advice loop instead."""
        if self.session is None or self.stop.is_set() or self.quit_sent:
            return
        if self.s.auto:
            self.wake.set()
            if not self.advising:
                self.advising = True
                self.spawn(self._advice_loop())
            return
        for label in self.labels:
            c = self.conns.get(label)
            if (c is None or c.closed.is_set()) and label not in self.reattaching:
                self.reattaching.add(label)
                self.spawn(self._reattach_loop(label))

    async def _reattach_loop(self, label: str) -> None:
        attempt = 0
        try:
            while not self.stop.is_set() and not self.quit_sent:
                c = self.conns.get(label)
                if c is not None and not c.closed.is_set():
                    return
                if self.session is None:
                    # No Hydra session (any more): nothing to attach to.
                    return
                p = self.primary()
                if p is None or self.token_generation != p.model.generation:
                    # Wait for a primary and its generation's token (a promotion sends a new one).
                    await asyncio.sleep(0.5)
                    continue
                try:
                    await self.attach(label)
                    return
                except HydraFail as e:
                    self.counters["attach_failures"] += 1
                    delay = jittered(backoff(attempt), self.backoff.rng)
                    self.event(label, f"attach failed: {e}; retry in {delay:.1f} s")
                except (OSError, ssl.SSLError) as e:
                    self.counters["attach_failures"] += 1
                    delay = jittered(backoff(attempt), self.backoff.rng)
                    self.event(label, f"cannot connect: {e}; retry in {delay:.1f} s")
                attempt += 1
                await asyncio.sleep(delay)
        finally:
            self.reattaching.discard(label)

    def standbys(self) -> List[Connection]:
        """The live standby connections."""
        return [c for c in self.live() if c.role == STANDBY]

    def advised_candidates(self, now: float) -> List[str]:
        """The advised servers to try now, best first: without a live connection and not backing off."""
        busy = {c.label for c in self.live()}
        return [x for x in (self.advice or []) if x not in busy and self.backoff.ready_at(x) <= now]

    async def _nap(self, seconds: float) -> None:
        """Sleeps up to ``seconds``, less if something wakes the advice loop."""
        self.wake.clear()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self.wake.wait(), max(0.05, seconds))

    async def _advice_loop(self) -> None:
        """Keeps ``--standbys`` standbys on the advised servers: tries them in the advised order, skips one that
        refuses or cannot be reached (backing off from it while the advice still lists it), never tries a server the
        advice does not list."""
        try:
            while not self.stop.is_set() and not self.quit_sent:
                if self.session is None:
                    # No Hydra session (any more): nothing to attach to.
                    return
                p = self.primary()
                if p is None or self.token_generation != p.model.generation or self.advice is None:
                    await self._nap(0.5)
                    continue
                if len(self.standbys()) >= min(self.s.standbys, self.standby_limit):
                    await self._nap(1.0)
                    continue
                now = time.monotonic()
                todo = self.advised_candidates(now)
                if not todo:
                    later = [self.backoff.ready_at(x) for x in self.advice if self.backoff.ready_at(x) > now]
                    await self._nap(min(later) - now if later else 1.0)
                    continue
                label = todo[0]
                try:
                    await self.attach(label)
                    self.backoff.succeeded(label)
                    continue
                except HydraFail as e:
                    self.counters["attach_failures"] += 1
                    delay = self.backoff.failed(label, time.monotonic())
                    self.event(label, f"attach failed: {e}; next advised server, this one again in {delay:.1f} s")
                except (OSError, ssl.SSLError) as e:
                    self.counters["attach_failures"] += 1
                    delay = self.backoff.failed(label, time.monotonic())
                    self.event(label, f"cannot connect: {e}; next advised server, this one again in {delay:.1f} s")
        finally:
            self.advising = False

    # -- loops --------------------------------------------------------------------------------

    async def say_loop(self) -> None:
        n = 0
        while not self.stop.is_set():
            await asyncio.sleep(self.s.say_every)
            if self.stop.is_set() or self.quit_sent:
                return
            n += 1
            p = self.primary()
            via = p.label if p else "queued"
            self.say(f"hydra tick {n} (primary {via})")

    async def watchdog(self) -> None:
        """Ends the run when the session is lost: no connection and no promotion for SESSION_GRACE."""
        while not self.stop.is_set():
            await asyncio.sleep(0.5)
            if self.live():
                self.lost_since = None
            elif self.lost_since is None:
                self.lost_since = time.monotonic()
            elif time.monotonic() - self.lost_since > SESSION_GRACE:
                self.event("client", f"SESSION LOST: no connection for {SESSION_GRACE:.0f} s")
                self.counters["lost"] = 1
                self.stop.set()

    async def stdin_loop(self) -> None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        try:
            await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        except (OSError, ValueError):
            return
        while not self.stop.is_set():
            raw = await reader.readline()
            if not raw:
                return
            self.user_line(raw.decode("utf-8", errors="replace").strip())

    def user_line(self, text: str) -> None:
        if not text:
            return
        if not text.startswith("/"):
            self.say(text)
            return
        cmd, _, rest = text[1:].partition(" ")
        cmd = cmd.lower()
        if cmd == "handoff":
            self.command("HYDRA HANDOFF" + (f" {rest}" if rest else ""))
        elif cmd == "list":
            self.command("HYDRA LIST")
        elif cmd == "status":
            self.print_status()
        elif cmd == "raw" and rest:
            self.command(rest)
        elif cmd == "quit":
            self.quit(rest or "hydra demo done")
        elif cmd == "drop":
            if rest:
                self.resume_prefer = rest if rest in self.labels else self.resume_prefer
            self.drop_all()
        else:
            self.event("client", f"unknown command /{cmd}")

    def quit(self, reason: str) -> None:
        p = self.primary()
        if p is not None and not self.quit_sent:
            self.quit_sent = True
            p.send(format_line("QUIT", reason))
        self.stop.set()

    def print_status(self) -> None:
        for label in self.labels:
            c = self.conns.get(label)
            if c is None:
                self.event(label, "no connection")
                continue
            chans = ", ".join(
                f"{name} ({len(members)})" for name, members in c.model.channels.values()
            )
            self.event(
                label,
                f"{c.role} generation {c.model.generation} nick {c.model.nick} channels {chans or '-'}",
            )
        models = [c.model.comparable() for c in self.live()]
        if len(models) > 1:
            same = all(m == models[0] for m in models)
            self.event("client", "connection models agree" if same else "connection models DIFFER")

    def summary(self) -> str:
        keys = [
            "sent",
            "resent",
            "queued",
            "flushed",
            "feed",
            "promotions",
            "resumed",
            "isolated",
            "detached",
            "attached",
            "attach_failures",
            "advice",
            "drops",
            "resumes",
            "resume_failures",
            "lost",
            "ended",
        ]
        parts = [f"{k}={self.counters[k]}" for k in keys]
        parts.append(f"duplicates={self.dedupe.duplicates}")
        parts.append(f"generations={','.join(self.promotions) or '-'}")
        p = self.primary()
        parts.append(f"primary={p.label if p else '-'}")
        return "SUMMARY " + " ".join(parts)

    async def run(self) -> int:
        try:
            await self.start_primary()
        except (HydraFail, OSError, ssl.SSLError) as e:
            self.event(self.labels[0], f"cannot start the session: {e}")
            return 2
        if not self.s.auto:
            for label in self.labels[1:]:
                try:
                    await self.attach(label)
                except (HydraFail, OSError, ssl.SSLError) as e:
                    self.event(label, f"attach failed: {e}; will retry")
        self.schedule_reattach()
        for loop in (self.say_loop(), self.watchdog(), self.stdin_loop()):
            self.spawn(loop)
        if self.s.resume_test > 0:
            self.spawn(self.resume_test(self.s.resume_test))
        if self.s.duration > 0:
            asyncio.get_running_loop().call_later(self.s.duration, self.quit, "hydra demo done")
        await self.stop.wait()
        self.print_status()
        if not self.quit_sent:
            self.quit("hydra demo done")
        await asyncio.sleep(0.3)
        await self.shutdown()
        self.write_out(self.summary())
        if self.ended is not None:
            return EXIT_ENDED
        return 1 if self.counters["lost"] else 0


def _feed_time(m: Message, tz: Optional[datetime.tzinfo] = None) -> Optional[str]:
    """Local ``HH:MM:SS`` (or in ``tz``) of a ``server-time`` tag (``2026-12-13T10:11:12.345Z``, UTC)."""
    t = m.tags.get("time")
    if not t:
        return None
    try:
        when = datetime.datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return when.astimezone(tz).strftime("%H:%M:%S")


def parse_args(argv: Sequence[str]) -> Settings:
    p = argparse.ArgumentParser(
        description="Hydra demo client: one IRC session over several servers (undernet.org/hydra)."
    )
    p.add_argument(
        "--servers",
        required=True,
        help="host:port[,host:port...]; the first is the primary. One entry: the standbys follow the server's "
        "HYDRA SERVERS advice; several: a standby on each of the others (overrides the advice)",
    )
    p.add_argument(
        "--auto",
        action="store_true",
        help="follow the server's HYDRA SERVERS advice for standbys even with several --servers (only the first is used)",
    )
    p.add_argument(
        "--standbys",
        type=int,
        default=DEFAULT_STANDBYS,
        metavar="N",
        help=f"standbys to keep when following the advice (1..{MAX_STANDBYS}, default {DEFAULT_STANDBYS})",
    )
    p.add_argument("--account", required=True, help="SASL PLAIN account")
    p.add_argument("--password", required=True, help="SASL PLAIN password")
    p.add_argument("--nick", required=True)
    p.add_argument("--channel", default="#hydra")
    p.add_argument("--cafile", help="CA bundle to verify the servers' TLS certificates")
    p.add_argument("--insecure", action="store_true", help="TLS without certificate verification")
    p.add_argument("--say-every", type=float, default=5.0, metavar="S", help="send a line every S seconds")
    p.add_argument("--duration", type=float, default=0.0, metavar="S", help="quit after S seconds (0: never)")
    p.add_argument(
        "-v",
        "--verbose",
        "--raw",
        dest="verbose",
        action="store_true",
        help="show every raw IRC line sent (>>) and received (<<) on every connection",
    )
    color = p.add_mutually_exclusive_group()
    color.add_argument(
        "--color",
        dest="color",
        action="store_const",
        const=True,
        default=None,
        help="colour the output even when it is not a terminal (raw IRC cyan, the client's own lines yellow)",
    )
    color.add_argument("--no-color", dest="color", action="store_const", const=False, help="no colours")
    p.add_argument(
        "--resume-test",
        type=float,
        default=0.0,
        metavar="S",
        help="after S seconds drop every connection without QUIT and resume on the second server",
    )
    a = p.parse_args(argv)
    try:
        servers = [parse_server(x.strip()) for x in a.servers.split(",") if x.strip()]
    except ValueError as e:
        p.error(str(e))
    if not servers:
        p.error("--servers names no server")
    if a.say_every <= 0:
        p.error("--say-every must be positive")
    if not 1 <= a.standbys <= MAX_STANDBYS:
        p.error(f"--standbys must be in 1..{MAX_STANDBYS}")
    auto = a.auto or len(servers) == 1
    if auto:
        servers = servers[:1]
    return Settings(
        servers=servers,
        account=a.account,
        password=a.password,
        nick=a.nick,
        channel=a.channel,
        # Hydra is offered only over TLS.
        tls=True,
        cafile=a.cafile,
        insecure=a.insecure,
        say_every=a.say_every,
        duration=a.duration,
        verbose=a.verbose,
        resume_test=a.resume_test,
        color=a.color,
        auto=auto,
        standbys=a.standbys,
    )


def main(argv: Sequence[str]) -> int:
    settings = parse_args(argv)
    client_box: List[HydraClient] = []

    async def amain() -> int:
        client = HydraClient(settings)
        client_box.append(client)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, client.quit, "interrupted")
        return await client.run()

    return asyncio.run(amain())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
