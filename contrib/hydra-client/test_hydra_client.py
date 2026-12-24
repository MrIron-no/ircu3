"""Unit tests of hydra_client.py: ``python3 -m unittest`` in this directory."""

import asyncio
import contextlib
import io
import time
import unittest

import hydra_client as hc


class TagsAndLines(unittest.TestCase):
    def test_tag_values_are_unescaped(self):
        self.assertEqual(
            hc.parse_tags(r"msgid=ab;time=2026-12-13T10:00:00.000Z;x=a\sb\:c\\d;flag"),
            {"msgid": "ab", "time": "2026-12-13T10:00:00.000Z", "x": "a b;c\\d", "flag": ""},
        )
        self.assertEqual(hc.unescape_tag_value(r"a\rb\nc\q\\"), "a\rb\ncq\\")
        self.assertEqual(hc.unescape_tag_value("end\\"), "end")
        self.assertEqual(hc.parse_tags("a=1;a=2;;"), {"a": "2"})

    def test_full_line(self):
        m = hc.parse_line("@msgid=7;time=2026-12-13T10:11:12.000Z :bob!~b@h PRIVMSG #c :hello  world\r\n")
        self.assertEqual(m.command, "PRIVMSG")
        self.assertEqual(m.params, ["#c", "hello  world"])
        self.assertEqual(m.prefix, "bob!~b@h")
        self.assertEqual(m.nick, "bob")
        self.assertEqual(m.tags["msgid"], "7")
        self.assertEqual(hc._feed_time(m, hc.datetime.timezone.utc), "10:11:12")
        plus2 = hc.datetime.timezone(hc.datetime.timedelta(hours=2))
        self.assertEqual(hc._feed_time(m, plus2), "12:11:12")
        self.assertIsNone(hc._feed_time(hc.parse_line("@time=bogus :a!b@c PRIVMSG #c :x")))

    def test_server_prefix_and_middle_params(self):
        m = hc.parse_line(":leaf2.testnet HYDRA STANDBY 0 102:17/5")
        self.assertIsNone(m.nick)
        self.assertEqual(m.params, ["STANDBY", "0", "102:17/5"])
        m = hc.parse_line("ping   :tok")
        self.assertEqual((m.command, m.params), ("PING", ["tok"]))
        self.assertEqual(hc.parse_line(":srv 001 alice").param(5, "x"), "x")

    def test_empty_lines(self):
        self.assertIsNone(hc.parse_line(""))
        self.assertIsNone(hc.parse_line("@a=1 :prefix"))

    def test_format_line(self):
        self.assertEqual(hc.format_line("PRIVMSG", "#c", "hi there"), "PRIVMSG #c :hi there")
        self.assertEqual(hc.format_line("PRIVMSG", "#c", "hi"), "PRIVMSG #c hi")
        self.assertEqual(hc.format_line("QUIT", ""), "QUIT :")
        self.assertEqual(hc.format_line("PONG", ":x"), "PONG ::x")
        self.assertEqual(hc.format_line("CAP", "END"), "CAP END")


class Negotiation(unittest.TestCase):
    def test_cap_names(self):
        self.assertEqual(hc.cap_names("sasl=PLAIN,EXTERNAL  batch "), {"sasl", "batch"})

    def test_choose_caps_without_resume_or_batch(self):
        offered = {"undernet.org/hydra", "sasl", "message-tags", "echo-message", "server-time", "multi-prefix"}
        req, missing = hc.choose_caps(offered)
        self.assertEqual(req, ["undernet.org/hydra", "sasl", "message-tags", "echo-message", "server-time"])
        self.assertEqual(missing, [])

    def test_choose_caps_with_resume_and_batch(self):
        offered = {"undernet.org/hydra", "undernet.org/resume", "batch", "sasl", "message-tags", "echo-message"}
        req, missing = hc.choose_caps(offered)
        self.assertEqual(
            req, ["undernet.org/hydra", "sasl", "message-tags", "echo-message", "undernet.org/resume", "batch"]
        )
        self.assertEqual(missing, [])

    def test_choose_caps_reports_missing_hydra(self):
        _, missing = hc.choose_caps({"sasl", "message-tags"})
        self.assertEqual(missing, ["undernet.org/hydra", "echo-message"])

    def test_the_drafts_cap_name_is_accepted(self):
        req, missing = hc.choose_caps({"draft/hydra", "sasl", "message-tags", "echo-message"})
        self.assertEqual((req[0], missing), ("draft/hydra", []))

    def test_the_standby_limit_is_the_caps_value(self):
        self.assertEqual(hc.hydra_standbys(["sasl=PLAIN", "undernet.org/hydra=standbys=3"]), 3)
        self.assertEqual(hc.hydra_standbys(["draft/hydra=future=1,standbys=2"]), 2)
        # Without a value (or a usable one) every server allows at least one.
        for items in (["undernet.org/hydra"], ["undernet.org/hydra=standbys=0"], ["undernet.org/hydra=standbys=x"], []):
            self.assertEqual(hc.hydra_standbys(items), 1, items)

    def test_sasl_plain(self):
        self.assertEqual(hc.sasl_plain("alice", "pw"), "YWxpY2UAYWxpY2UAcHc=")

    def test_parse_server(self):
        self.assertEqual(hc.parse_server("127.0.0.1:6697"), ("127.0.0.1", 6697))
        self.assertEqual(hc.parse_server("[::1]:6667"), ("::1", 6667))
        for bad in ("host", "host:", ":1", "h:p"):
            with self.assertRaises(ValueError):
                hc.parse_server(bad)

    def test_backoff(self):
        self.assertEqual([hc.backoff(i) for i in range(7)], [1, 2, 4, 8, 16, 30, 30])
        self.assertEqual(hc.backoff(1000), hc.REATTACH_MAX)

    def test_jitter_stays_within_bounds_and_the_cap(self):
        rng = hc.random.Random(1)
        for attempt in range(8):
            base = hc.backoff(attempt)
            for _ in range(50):
                d = hc.jittered(base, rng)
                self.assertGreaterEqual(d, base * (1 - hc.REATTACH_JITTER))
                self.assertLessEqual(d, min(hc.REATTACH_MAX, base * (1 + hc.REATTACH_JITTER)))
        delays = {round(hc.jittered(4.0, rng), 6) for _ in range(20)}
        self.assertGreater(len(delays), 1, "jittered")

    def test_per_server_backoff_grows_and_resets_on_success(self):
        b = hc.Backoff(hc.random.Random(3))
        self.assertEqual(b.ready_at("a"), 0.0)
        d1 = b.failed("a", 100.0)
        d2 = b.failed("a", 100.0)
        d3 = b.failed("a", 100.0)
        self.assertTrue(0.8 <= d1 <= 1.2 and 1.6 <= d2 <= 2.4 and 3.2 <= d3 <= 4.8, (d1, d2, d3))
        self.assertEqual(b.ready_at("a"), 100.0 + d3)
        self.assertEqual(b.attempts("a"), 3)
        self.assertEqual(b.ready_at("b"), 0.0, "per server")
        b.succeeded("a")
        self.assertEqual((b.attempts("a"), b.ready_at("a")), (0, 0.0))

    def test_parse_advice(self):
        m = hc.parse_line(":leaf1 HYDRA SERVERS 127.0.0.1:16702 [::1]:6697 bogus irc.example.net:6697")
        self.assertEqual(hc.parse_advice(m), ["127.0.0.1:16702", "::1:6697", "irc.example.net:6697"])
        self.assertEqual(hc.parse_advice(hc.parse_line(":leaf1 HYDRA SERVERS")), [])
        self.assertIsNone(hc.parse_advice(hc.parse_line(":leaf1 HYDRA PRIMARY 1")))

    def test_auto_and_standbys_args(self):
        base = ["--account", "x", "--password", "p", "--nick", "n"]
        s = hc.parse_args(["--servers", "a:1"] + base)
        self.assertTrue(s.auto, "one server: follow the advice")
        self.assertEqual(s.standbys, 1)
        s = hc.parse_args(["--servers", "a:1,b:2"] + base)
        self.assertFalse(s.auto, "several servers override the advice")
        s = hc.parse_args(["--servers", "a:1,b:2", "--auto", "--standbys", "2"] + base)
        self.assertTrue(s.auto)
        self.assertEqual((s.servers, s.standbys), ([("a", 1)], 2))
        for bad in ("0", "4"):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                hc.parse_args(["--servers", "a:1", "--standbys", bad] + base)

    def test_args(self):
        s = hc.parse_args(
            ["--servers", "a:1,b:2", "--account", "alice", "--password", "p", "--nick", "al", "--insecure"]
        )
        self.assertEqual(s.servers, [("a", 1), ("b", 2)])
        self.assertTrue(s.tls and s.insecure)
        self.assertEqual(s.channel, "#hydra")
        s = hc.parse_args(["--servers", "a:1", "--account", "x", "--password", "p", "--nick", "n", "--say-every", "2"])
        self.assertTrue(s.tls, "Hydra is offered only over TLS")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            hc.parse_args(["--servers", "a:1", "--account", "x", "--password", "p", "--nick", "n", "--plaintext"])
        self.assertEqual(s.say_every, 2.0)
        self.assertEqual(s.resume_test, 0.0)
        s = hc.parse_args(["--servers", "a:1", "--account", "x", "--password", "p", "--nick", "n", "--resume-test", "7"])
        self.assertEqual(s.resume_test, 7.0)


class Dedupe(unittest.TestCase):
    def test_first_only_and_counts(self):
        d = hc.Deduper()
        self.assertTrue(d.first("a"))
        self.assertFalse(d.first("a"))
        self.assertTrue(d.first("b"))
        self.assertEqual(d.duplicates, 1)
        self.assertEqual(len(d), 2)

    def test_capacity_forgets_the_oldest(self):
        d = hc.Deduper(capacity=2)
        for x in ("a", "b", "c"):
            self.assertTrue(d.first(x))
        self.assertTrue(d.first("a"), "a was forgotten")
        self.assertFalse(d.first("c"))


class Model(unittest.TestCase):
    def feed(self, model, *lines):
        for line in lines:
            model.apply(hc.parse_line(line))

    def test_roles_and_generations(self):
        m = hc.ConnModel("alice")
        self.assertEqual(m.role, hc.CONNECTING)
        self.feed(m, ":s HYDRA SESSION abc 0 101:5/9")
        self.assertEqual((m.role, m.generation, m.attach_id), (hc.PRIMARY, 0, "101:5/9"))
        # An older server's SUSPENDED is harmless: the role stays.
        self.feed(m, ":s HYDRA SUSPENDED")
        self.assertEqual(m.role, hc.PRIMARY)
        self.assertFalse(hasattr(hc, "SUSPENDED"))
        self.feed(m, ":s HYDRA PRIMARY 0")
        self.assertEqual(m.role, hc.PRIMARY)
        self.feed(m, ":s HYDRA STANDBY 1 101:5/9")
        self.assertEqual((m.role, m.generation), (hc.STANDBY, 1))
        self.feed(m, ":s HYDRA PRIMARY 2")
        self.assertEqual((m.role, m.generation), (hc.PRIMARY, 2))
        self.feed(m, ":s HYDRA DETACHED SESSION_ENDED")
        self.assertEqual((m.role, m.detached_reason), (hc.DETACHED, "SESSION_ENDED"))
        m = hc.ConnModel("alice")
        self.feed(m, ":s HYDRA PRIMARY 3", ":s HYDRA DETACHED ISOLATED")
        self.assertEqual((m.role, m.detached_reason), (hc.DETACHED, "ISOLATED"))

    def test_channels_and_members(self):
        m = hc.ConnModel("alice")
        self.feed(
            m,
            ":s 001 Alice :hi",
            ":Alice!~a@h JOIN #Hydra",
            ":s 353 Alice = #hydra :@bob Alice +carol",
            ":s 366 Alice #hydra :End",
            ":dave!~d@h JOIN #hydra",
            ":carol!~c@h NICK carla",
            ":bob!~b@h PART #hydra :bye",
            ":dave!~d@h QUIT :gone",
        )
        self.assertEqual(m.nick, "Alice")
        self.assertEqual(m.members("#HYDRA"), ["Alice", "carla"])
        self.feed(m, ":bob!~b@h KICK #hydra Alice :out")
        self.assertEqual(m.channels, {})

    def test_comparable_matches_between_mirrors(self):
        a, b = hc.ConnModel("alice"), hc.ConnModel("alice")
        lines = [":alice!~a@h JOIN #c", ":s 353 alice = #c :alice bob", ":s 366 alice #c :End"]
        self.feed(a, *lines)
        self.feed(b, *lines)
        self.assertEqual(a.comparable(), b.comparable())
        self.feed(b, ":bob!~b@h PART #c")
        self.assertNotEqual(a.comparable(), b.comparable())

    def test_feed_text(self):
        f = lambda line: hc.feed_text(hc.parse_line(line))
        self.assertEqual(f(":bob!~b@h PRIVMSG #c :hi"), "#c <bob> hi")
        self.assertEqual(f(":bob!~b@h QUIT :*.net *.split"), "<-- bob quit (*.net *.split)")
        self.assertEqual(f(":bob!~b@h JOIN #c"), "#c --> bob joined")
        self.assertIsNone(f(":s 001 bob :hi"))


# ---------------------------------------------------------------------------------------------
# The client against two scripted fake servers
# ---------------------------------------------------------------------------------------------


class FakeServer:
    """A scripted server: reacts to the client's lines like an ircu3 node offering Hydra."""

    def __init__(self, name, caps="sasl=PLAIN message-tags echo-message server-time undernet.org/hydra=standbys=3"):
        self.name = name
        self.caps = caps
        self.writers = []
        self.received = []
        self.server = None
        self.port = None
        self.attach_reply = None  # None: succeed; else a FAIL code.
        self.resume_ok = None  # The token a RESUME succeeds with (else FAIL RESUME INVALID_TOKEN).
        self.tokens = 0
        self.advice = None  # The HYDRA SERVERS advice sent at the start (None: none, as an older server).
        self.start_reply = None  # None: a registration starts a Hydra session; else the FAIL code it gets instead.
        self.resume_hydra = True  # A resumed session is a Hydra session (HYDRA SESSION first after the batch).
        self.attach_times = []  # When each HYDRA ATTACH arrived (monotonic).
        self.echo = True  # Echo PRIVMSGs back (echo-message); False: they are lost (a failover window).
        self.msgids = 0

    def label(self):
        return f"127.0.0.1:{self.port}"

    def advise(self, servers):
        """Sends ``HYDRA SERVERS`` on every connection (the primary is the one that listens)."""
        for w in self.writers:
            if not w.is_closing():
                self.send(w, "HYDRA SERVERS " + " ".join(servers))

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    def send(self, w, line):
        w.write((f":{self.name} {line}" if not line.startswith((":", "@")) else line).encode() + b"\r\n")

    async def handle(self, reader, writer):
        self.writers.append(writer)
        attach = None
        resumed = False
        while True:
            raw = await reader.readline()
            if not raw:
                break
            line = raw.decode().rstrip("\r\n")
            self.received.append(line)
            m = hc.parse_line(line)
            if m.command == "CAP" and m.param(0) == "LS":
                self.send(writer, f"CAP * LS :{self.caps}")
            elif m.command == "CAP" and m.param(0) == "REQ":
                self.send(writer, f"CAP * ACK :{m.param(1)}")
                if "undernet.org/resume" in m.param(1).split():
                    self.tokens += 1
                    self.send(writer, f"RESUME TOKEN tok-{self.name}-{self.tokens}")
            elif m.command == "RESUME":
                if m.param(0) == self.resume_ok:
                    resumed = True
                    self.send(writer, "RESUME SUCCESS alice")
                else:
                    self.send(writer, "FAIL RESUME INVALID_TOKEN :Cannot resume connection, token is not valid")
            elif m.command == "AUTHENTICATE" and m.param(0) == "PLAIN":
                writer.write(b"AUTHENTICATE +\r\n")
            elif m.command == "AUTHENTICATE":
                self.send(writer, "903 * :SASL authentication successful")
            elif m.command == "HYDRA" and m.param(0) == "ATTACH":
                attach = (m.param(1), m.param(2))
                self.attach_times.append(time.monotonic())
            elif m.command == "CAP" and m.param(0) == "END":
                if attach and self.attach_reply:
                    self.send(writer, f"FAIL HYDRA {self.attach_reply} :refused")
                    self.send(writer, "ERROR :Closing link")
                    writer.close()
                    return
                if resumed:
                    # The replay in a resume batch, then (for a Hydra session) its lines, HYDRA SESSION first.
                    self.send(writer, "BATCH +r1 draft/resume-0.6")
                    self.send(writer, "@batch=r1 :leaf 001 alice :Welcome")
                    self.send(writer, "@batch=r1 :alice!~a@h JOIN #hydra")
                    self.send(writer, "BATCH -r1")
                    if self.resume_hydra:
                        self.send(writer, "HYDRA SESSION sid1 1 103:1/4")
                        self.send(writer, "HYDRA PRIMARY 1")
                        self.send(writer, "HYDRA TOKEN 1 1.cccc")
                    else:
                        self.send(writer, "@msgid=q1 :bob!~b@h PRIVMSG #hydra :while you were away")
                elif attach:
                    self.send(writer, "001 alice :Welcome")
                    self.send(writer, ":alice!~a@h JOIN #hydra")
                    self.send(writer, f"HYDRA STANDBY {attach[1].split('.')[0]} 102:1/7")
                else:
                    # The registration starts the session: its lines right after the welcome burst.
                    self.send(writer, "001 alice :Welcome")
                    self.send(writer, "422 alice :MOTD File is missing")
                    if self.start_reply is not None:
                        self.send(writer, f"FAIL HYDRA {self.start_reply} :refused")
                        continue
                    self.send(writer, "HYDRA SESSION sid1 0 101:1/3")
                    self.send(writer, "HYDRA PRIMARY 0")
                    self.send(writer, "HYDRA TOKEN 0 0.aaaa")
                    if self.advice is not None:
                        self.send(writer, "HYDRA SERVERS " + " ".join(self.advice))
            elif m.command == "JOIN":
                self.send(writer, f":alice!~a@h JOIN {m.param(0)}")
            elif m.command == "PRIVMSG" and self.echo:
                self.msgids += 1
                self.send(writer, f"@msgid={self.name}-{self.msgids} :alice!~a@h PRIVMSG {m.param(0)} :{m.param(1)}")
        writer.close()


class Output(unittest.TestCase):
    def client(self, color, verbose=True):
        settings = hc.Settings(
            servers=[("127.0.0.1", 1)],
            account="alice",
            password="pw",
            nick="alice",
            channel="#hydra",
            tls=False,
            cafile=None,
            insecure=False,
            say_every=3600,
            duration=0,
            verbose=verbose,
            color=color,
        )
        return hc.HydraClient(settings, out=io.StringIO())

    def test_raw_and_own_lines_get_different_colours(self):
        c = self.client(color=True)
        c.raw("leaf1", "<<", ":leaf1 001 alice :Welcome")
        c.raw("leaf1", ">>", "JOIN #hydra")
        c.event("client", "PROMOTED")
        raw_in, raw_out, own = c.out.getvalue().splitlines()
        self.assertTrue(raw_in.startswith(hc.RAW_COLOR) and raw_in.endswith(hc.RESET), raw_in)
        self.assertTrue(raw_out.startswith(hc.RAW_COLOR), raw_out)
        self.assertTrue(own.startswith(hc.OWN_COLOR) and own.endswith(hc.RESET), own)
        self.assertNotEqual(hc.RAW_COLOR, hc.OWN_COLOR)

    def test_standby_raw_lines_get_their_own_colour(self):
        c = self.client(color=True)
        c.raw("leaf1", "<<", "PING :a", hc.PRIMARY)
        c.raw("leaf2", "<<", "PING :b", hc.STANDBY)
        c.raw("leaf3", ">>", "CAP LS 302", hc.CONNECTING)
        primary, standby, connecting = c.out.getvalue().splitlines()
        self.assertTrue(primary.startswith(hc.RAW_COLOR), primary)
        self.assertTrue(standby.startswith(hc.STANDBY_COLOR), standby)
        self.assertTrue(connecting.startswith(hc.RAW_COLOR), connecting)
        self.assertEqual(len({hc.RAW_COLOR, hc.STANDBY_COLOR, hc.OWN_COLOR}), 3)

    def test_a_connection_keeps_the_colour_of_its_purpose_and_last_role(self):
        c = self.client(color=True)
        conn = hc.Connection(c, ("127.0.0.1", 1), "leaf2", purpose=hc.STANDBY)
        self.assertEqual(conn.raw_role(), hc.STANDBY)  # handshake, before HYDRA STANDBY
        conn.model.role = hc.STANDBY
        self.assertEqual(conn.raw_role(), hc.STANDBY)
        conn.model.role = hc.PRIMARY  # promoted
        self.assertEqual(conn.raw_role(), hc.PRIMARY)
        conn.model.role = hc.DETACHED
        self.assertEqual(conn.raw_role(), hc.PRIMARY)  # keeps its last colour
        first = hc.Connection(c, ("127.0.0.1", 1), "leaf1")
        self.assertEqual(first.raw_role(), hc.PRIMARY)

    def test_the_advice_gets_its_own_yellow_line(self):
        c = self.client(color=True)
        c.event("client", "own")
        c.advice_line("leaf1", ["127.0.0.1:2", "127.0.0.1:3"])
        own, advice = c.out.getvalue().splitlines()
        self.assertTrue(advice.startswith(hc.ADVICE_COLOR) and advice.endswith(hc.RESET), advice)
        self.assertIn("HYDRA SERVERS advice: 127.0.0.1:2 127.0.0.1:3", advice)
        self.assertEqual(len({hc.RAW_COLOR, hc.STANDBY_COLOR, hc.OWN_COLOR, hc.ADVICE_COLOR}), 4)

    def test_no_colour_when_not_a_terminal(self):
        c = self.client(color=None)
        c.raw("leaf1", "<<", "PING :x")
        c.event("client", "hello")
        self.assertNotIn("\x1b[", c.out.getvalue())

    def test_flags(self):
        s = hc.parse_args(["--servers", "a:1", "--account", "a", "--password", "p", "--nick", "n", "--raw", "--color"])
        self.assertTrue(s.verbose)
        self.assertTrue(s.color)
        s = hc.parse_args(["--servers", "a:1", "--account", "a", "--password", "p", "--nick", "n", "--no-color"])
        self.assertFalse(s.verbose)
        self.assertFalse(s.color)


class NonBlockingOutput(unittest.TestCase):
    def test_a_full_non_blocking_terminal_waits_instead_of_raising(self):
        import os
        import threading

        r, w = os.pipe()
        os.set_blocking(w, False)
        out = open(w, "w", buffering=1)
        got = bytearray()

        def drain():
            time.sleep(0.2)  # let the pipe fill so the writer hits EAGAIN
            while True:
                chunk = os.read(r, 65536)
                if not chunk:
                    return
                got.extend(chunk)
                time.sleep(0.001)

        t = threading.Thread(target=drain)
        t.start()
        text = "x" * 500_000
        hc.write_blocking(out, text + "\n")
        out.close()
        t.join(5)
        os.close(r)
        self.assertEqual(bytes(got), (text + "\n").encode())


class ClientFlow(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.s1, self.s2 = FakeServer("leaf1"), FakeServer("leaf2")
        await self.s1.start()
        await self.s2.start()
        self.out = io.StringIO()
        settings = hc.Settings(
            servers=[("127.0.0.1", self.s1.port), ("127.0.0.1", self.s2.port)],
            account="alice",
            password="pw",
            nick="alice",
            channel="#hydra",
            tls=False,
            cafile=None,
            insecure=False,
            say_every=3600,
            duration=0,
            verbose=False,
        )
        self.client = hc.HydraClient(settings, out=self.out)

    async def asyncTearDown(self):
        await self.client.shutdown()
        for s in (self.s1, self.s2):
            s.server.close()

    async def until(self, pred, what):
        for _ in range(200):
            if pred():
                return
            await asyncio.sleep(0.01)
        self.fail(f"{what}; output:\n{self.out.getvalue()}")

    async def test_start_attach_dedupe_promotion_queue_and_reattach(self):
        c = self.client
        await c.start_primary()
        self.assertEqual((c.session, c.token), ("sid1", "0.aaaa"))
        # The registration started the session: no command asked for it, and the channel is joined after it.
        self.assertFalse(any(line.startswith("HYDRA") for line in self.s1.received), self.s1.received)
        await self.until(lambda: "JOIN #hydra" in self.s1.received, "joined")
        self.assertIn("AUTHENTICATE YWxpY2UAYWxpY2UAcHc=", self.s1.received)
        label1, label2 = c.labels
        await c.attach(label2)
        self.assertIn("HYDRA ATTACH sid1 0.aaaa", self.s2.received)
        # ATTACH goes after SASL and before CAP END.
        r = self.s2.received
        self.assertLess(r.index("HYDRA ATTACH sid1 0.aaaa"), r.index("CAP END"))
        self.assertEqual(c.conns[label2].role, hc.STANDBY)

        # The same message on both connections is shown once, tagged with the first.
        w1, w2 = self.s1.writers[0], self.s2.writers[0]
        await self.until(lambda: c.counters["feed"] == 1, "own join shown")
        self.s2.send(w2, "@msgid=m1 :bob!~b@h PRIVMSG #hydra :one")
        await self.until(lambda: c.counters["feed"] == 2, "feed")
        self.s1.send(w1, "@msgid=m1 :bob!~b@h PRIVMSG #hydra :one")
        await asyncio.sleep(0.05)
        self.assertEqual(c.counters["feed"], 2)
        self.assertEqual(c.dedupe.duplicates, 1)
        self.assertIn(f"[{label2}] #hydra <bob> one", self.out.getvalue())

        # An older server's SUSPENDED changes nothing: the primary still sends.
        self.s1.send(w1, "HYDRA SUSPENDED")
        await asyncio.sleep(0.05)
        c.say("still primary")
        await self.until(lambda: "PRIVMSG #hydra :still primary" in self.s1.received, "sent")

        # The primary is isolated: the client drops that connection at once (without waiting for the server), queues
        # meanwhile, and leaf2 is promoted with a new token; leaf1 is re-attached.
        self.s1.send(w1, "HYDRA DETACHED ISOLATED")
        await self.until(lambda: c.conns[label1].closed.is_set(), "isolated primary dropped")
        self.assertEqual(c.counters["isolated"], 1)
        self.assertIn("DETACHED ISOLATED", self.out.getvalue())
        c.say("during failover")
        self.assertEqual(len(c.queue), 1)
        self.s2.send(w2, "HYDRA PRIMARY 1")
        self.s2.send(w2, "HYDRA TOKEN 1 1.bbbb")
        await self.until(lambda: "PRIVMSG #hydra :during failover" in self.s2.received, "flush after promotion")
        self.assertEqual(c.primary().label, label2)
        await self.until(lambda: "HYDRA ATTACH sid1 1.bbbb" in self.s1.received, "re-attach with the new token")
        await self.until(lambda: c.conns[label1].role == hc.STANDBY, "leaf1 standby again")
        self.assertEqual(c.counters["promotions"], 1)
        summary = c.summary()
        self.assertIn("promotions=1", summary)
        self.assertIn("isolated=1", summary)
        self.assertNotIn("suspended=", summary)
        self.assertIn(f"generations={label1}@g0,{label2}@g1", summary)
        self.assertIn(f"primary={label2}", summary)

    async def test_messages_without_an_echo_are_sent_again_at_primary(self):
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        self.assertEqual(c.standby_limit, 3, "the cap's value")
        c.say("was echoed")
        await self.until(lambda: not c.unechoed and "PRIVMSG #hydra :was echoed" in self.s1.received, "echo seen")
        # The primary's server stops answering: its last line has no echo, and it is lost with the primary.
        self.s1.echo = False
        c.say("was lost")
        await self.until(lambda: "PRIVMSG #hydra :was lost" in self.s1.received, "sent")
        self.assertEqual([t for _, t, _, _ in c.unechoed], ["was lost"])
        self.s1.send(self.s1.writers[0], "HYDRA DETACHED ISOLATED")
        await self.until(lambda: c.conns[label1].closed.is_set(), "isolated")
        self.s2.send(self.s2.writers[0], "HYDRA PRIMARY 1")
        await self.until(lambda: "PRIVMSG #hydra :was lost" in self.s2.received, "sent again through the new primary")
        self.assertNotIn("PRIVMSG #hydra :was echoed", self.s2.received, "an echoed message is never sent again")
        self.assertEqual(c.counters["resent"], 1)
        self.assertIn("resent=1", c.summary())
        await self.until(lambda: not c.unechoed, "its echo arrived")

    async def test_no_resend_without_a_lost_connection(self):
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        # The server holds the echo back: the message is still without one.
        self.s1.echo = False
        c.say("not lost")
        await self.until(lambda: "PRIVMSG #hydra :not lost" in self.s1.received, "sent")
        # HYDRA PRIMARY again on the same connection: nothing was lost, nothing is sent again.
        self.s1.send(self.s1.writers[0], "HYDRA PRIMARY 0")
        await asyncio.sleep(0.1)
        self.assertEqual(self.s1.received.count("PRIVMSG #hydra :not lost"), 1)
        # A planned handoff: the standby becomes primary while the old connection stays open. No resend.
        self.s2.send(self.s2.writers[0], "HYDRA PRIMARY 1")
        await asyncio.sleep(0.1)
        self.assertNotIn("PRIVMSG #hydra :not lost", self.s2.received)
        self.assertEqual(c.counters["resent"], 0)
        self.assertEqual([t for _, t, _, _ in c.unechoed], ["not lost"])

    async def test_refused_attach_retries_with_backoff(self):
        c = self.client
        self.s2.attach_reply = "UNKNOWN_SESSION"
        await c.start_primary()
        c.schedule_reattach()
        label2 = c.labels[1]
        await self.until(lambda: c.counters["attach_failures"] >= 1, "first refusal")
        self.assertIn("attach failed: UNKNOWN_SESSION", self.out.getvalue())
        self.s2.attach_reply = None
        await asyncio.sleep(1.3)
        await self.until(lambda: label2 in c.conns and c.conns[label2].role == hc.STANDBY, "retry succeeds")

    async def test_resume_after_every_connection_dropped(self):
        resume_caps = "sasl=PLAIN message-tags echo-message server-time undernet.org/hydra undernet.org/resume batch"
        self.s1.caps = self.s2.caps = resume_caps
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        self.assertEqual(c.resume_token, "tok-leaf1-1", "the primary's token is the session's")
        await c.attach(label2)
        self.assertEqual(c.resume_token, "tok-leaf1-1", "a standby's token is not")
        # Every connection drops at once: the session is resumed on the last primary's server first.
        self.s1.resume_ok = "tok-leaf1-1"
        c.drop_all()
        await self.until(lambda: c.counters["resumes"] == 1, "resumed")
        r = self.s1.received
        self.assertIn("RESUME tok-leaf1-1", r)
        self.assertLess(r.index("RESUME tok-leaf1-1"), len(r) - 1 - r[::-1].index("CAP END"))
        self.assertEqual(c.primary().label, label1)
        self.assertEqual(c.resume_token, "tok-leaf1-2", "rotated: the new connection's token")
        self.assertIn("RESUMED: session resumed as alice", self.out.getvalue())
        # The first line after the resume batch is HYDRA SESSION: a Hydra session.
        await self.until(lambda: "the resumed session is a Hydra session" in self.out.getvalue(), "decided")
        # HYDRA PRIMARY follows the resume batch; it is no promotion.
        await self.until(lambda: "PRIMARY after the resume, generation 1" in self.out.getvalue(), "primary after the batch")
        self.assertEqual(c.counters["promotions"], 0)
        # The other server takes a standby again with the new generation's token.
        await self.until(lambda: "HYDRA ATTACH sid1 1.cccc" in self.s2.received, "re-attach after the resume")
        self.assertIn("resumes=1", c.summary())

    async def test_a_registration_that_starts_no_session_fails_with_the_servers_code(self):
        self.s1.start_reply = "TOO_MANY_SESSIONS"
        with self.assertRaises(hc.HydraFail) as e:
            await self.client.start_primary()
        self.assertEqual(e.exception.code, "TOO_MANY_SESSIONS")
        self.assertIsNone(self.client.session)

    async def test_a_resumed_ordinary_session_goes_on_without_standbys(self):
        resume_caps = "sasl=PLAIN message-tags echo-message server-time undernet.org/hydra undernet.org/resume batch"
        self.s1.caps = self.s2.caps = resume_caps
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        attaches = len(self.s2.attach_times)
        # The session is resumed, but the first line after the batch is no HYDRA SESSION: it is not a Hydra session
        # (any more), so the client goes on with this connection alone.
        self.s1.resume_ok = "tok-leaf1-1"
        self.s1.resume_hydra = False
        self.s2.attach_reply = "UNKNOWN_SESSION"
        c.drop_all()
        await self.until(lambda: c.counters["resumed_plain"] == 1, "decided: not a Hydra session")
        self.assertIsNone(c.session)
        self.assertIsNone(c.token)
        self.assertEqual(c.primary().label, label1)
        self.assertIn("the resumed session is not a Hydra session", self.out.getvalue())
        await self.until(lambda: c.counters["feed"] >= 1, "the queued message shown")
        c.say("back again")
        await self.until(lambda: "PRIVMSG #hydra :back again" in self.s1.received, "sent through the resumed connection")
        await asyncio.sleep(0.2)
        self.assertEqual(len(self.s2.attach_times), attaches, "no standby attached")

    async def test_resume_prefers_the_test_server_and_stops_on_invalid_token(self):
        resume_caps = "sasl=PLAIN message-tags echo-message server-time undernet.org/hydra undernet.org/resume batch"
        self.s1.caps = self.s2.caps = resume_caps
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        c.resume_prefer = label2
        self.assertEqual(c.resume_order(), [label2, label1])
        # Neither server knows the token: INVALID_TOKEN ends the attempts.
        c.drop_all()
        await self.until(lambda: c.counters["resume_failures"] == 1 and not c.resuming, "gave up")
        self.assertIn("RESUME tok-leaf1-1", self.s2.received)
        self.assertNotIn("RESUME tok-leaf1-1", self.s1.received)
        self.assertIn("token not valid", self.out.getvalue())

    async def test_resume_falls_back_to_a_standbys_token(self):
        resume_caps = "sasl=PLAIN message-tags echo-message server-time undernet.org/hydra undernet.org/resume batch"
        self.s1.caps = self.s2.caps = resume_caps
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        # Every connection drops at once, but leaf1 handed the session off to the standby before leaf2 noticed that
        # connection's loss too: the standby's token is the session's, and its HYDRA PRIMARY never reached the client.
        self.s2.resume_ok = "tok-leaf2-1"
        c.resume_prefer = label2
        c.drop_all()
        await self.until(lambda: c.counters["resumes"] == 1, "resumed with the standby's token")
        r = self.s2.received
        self.assertLess(r.index("RESUME tok-leaf1-1"), r.index("RESUME tok-leaf2-1"), "the session's token first")
        self.assertEqual(c.counters["resume_failures"], 1)
        self.assertEqual(c.primary().label, label2)
        self.assertEqual(c.resume_token, "tok-leaf2-3", "rotated: the successful connection's token")
        self.assertNotIn("cannot be resumed", self.out.getvalue())

    async def test_hydra_session_after_a_resume_restores_a_lost_session_id(self):
        resume_caps = "sasl=PLAIN message-tags echo-message server-time undernet.org/hydra undernet.org/resume batch"
        self.s1.caps = self.s2.caps = resume_caps
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        # Every connection drops and the client forgets its session (as after a restart that kept only the resume
        # token): the HYDRA SESSION sent after the resume batch tells it again, so standbys can attach.
        self.s1.resume_ok = "tok-leaf1-1"
        c.drop_all()
        c.session = None
        await self.until(lambda: c.counters["resumes"] == 1, "resumed")
        await self.until(lambda: c.session == "sid1", "session id from HYDRA SESSION")
        self.assertEqual(c.primary().model.attach_id, "103:1/4")
        await self.until(lambda: "HYDRA ATTACH sid1 1.cccc" in self.s2.received, "re-attach after the resume")

    async def test_no_resume_without_the_cap(self):
        c = self.client
        await c.start_primary()
        self.assertIsNone(c.resume_token)
        c.drop_all()
        await asyncio.sleep(0.1)
        self.assertFalse(c.resuming)
        self.assertEqual(c.counters["resumes"], 0)

    async def test_explicit_servers_override_the_advice(self):
        s3 = FakeServer("leaf3")
        await s3.start()
        try:
            self.s1.advice = [s3.label()]
            c = self.client
            await c.start_primary()
            await self.until(lambda: c.advice == [s3.label()], "advice seen")
            self.assertIn("HYDRA SERVERS advice", self.out.getvalue())
            self.assertIn("shown only", self.out.getvalue())
            c.schedule_reattach()
            label2 = c.labels[1]
            await self.until(lambda: label2 in c.conns and c.conns[label2].role == hc.STANDBY, "explicit standby")
            await asyncio.sleep(0.3)
            self.assertEqual(s3.received, [], "an advised server the operator did not list is not used")
            self.assertEqual(c.labels, [self.s1.label(), self.s2.label()])
        finally:
            s3.server.close()

    async def test_a_kill_ends_the_session_for_good(self):
        c = self.client

        async def no_stdin():
            return None

        c.stdin_loop = no_stdin
        task = asyncio.ensure_future(c.run())
        await self.until(lambda: c.counters["attached"] == 1, "standby attached")
        w1, w2 = self.s1.writers[0], self.s2.writers[-1]
        # An operator KILLs alice: the primary gets KILL and ERROR, the standby DETACHED SESSION_ENDED.
        self.s1.send(w1, ":*.testnet KILL alice :*.testnet (bye)")
        self.s1.send(w1, "ERROR :Closing Link: alice by leaf1.testnet (Killed (*.testnet (bye)))")
        self.s2.send(w2, "HYDRA DETACHED SESSION_ENDED")
        self.s2.send(w2, "ERROR :Closing Link: alice by leaf2.testnet (Hydra session detached (SESSION_ENDED))")
        code = await asyncio.wait_for(task, 5)
        self.assertEqual(code, hc.EXIT_ENDED)
        out = self.out.getvalue()
        self.assertEqual(out.count("SESSION ENDED"), 1, out)
        self.assertIn("SESSION ENDED: killed by *.testnet (*.testnet (bye))", out)
        self.assertIn("ended=1", out)
        attaches = [l for l in self.s2.received if l.startswith("HYDRA ATTACH")]
        self.assertEqual(len(attaches), 1, "no re-attach after the end")
        self.assertNotIn("QUIT", " ".join(self.s1.received + self.s2.received))
        c.say("after the end")
        self.assertEqual(len(c.queue), 0, "nothing queued after the end")

    async def test_session_ended_on_a_standby_ends_the_session(self):
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        self.s2.send(self.s2.writers[-1], "HYDRA DETACHED SESSION_ENDED")
        await self.until(lambda: c.ended is not None, "ended")
        self.assertEqual(c.ended, "session ended")
        self.assertTrue(c.stop.is_set())
        await self.until(lambda: c.conns[label1].closed.is_set(), "the primary closed too")
        await asyncio.sleep(1.3)
        attaches = [l for l in self.s2.received if l.startswith("HYDRA ATTACH")]
        self.assertEqual(len(attaches), 1, "no re-attach after the end")

    async def test_our_own_quit_is_no_session_end(self):
        c = self.client
        await c.start_primary()
        label1, label2 = c.labels
        await c.attach(label2)
        c.quit("done")
        await self.until(lambda: "QUIT done" in self.s1.received, "our QUIT")
        self.s2.send(self.s2.writers[-1], "HYDRA DETACHED SESSION_ENDED")
        await asyncio.sleep(0.1)
        self.assertIsNone(c.ended)
        self.assertNotIn("SESSION ENDED", self.out.getvalue())

    def test_killed_reason(self):
        self.assertEqual(
            hc.killed_reason("Closing Link: alice by leaf1.testnet (Killed (*.testnet (bye)))"), "*.testnet (bye)"
        )
        self.assertEqual(hc.killed_reason("Closing Link: x (Ping timeout)"), "")

    async def test_missing_hydra_cap_fails_setup(self):
        self.s1.caps = "sasl message-tags"
        with self.assertRaises(hc.HydraFail) as e:
            await self.client.start_primary()
        self.assertEqual(e.exception.code, "NEED_CAPS")


class AdviceFlow(unittest.IsolatedAsyncioTestCase):
    """One ``--servers`` entry: the standbys follow the server's ``HYDRA SERVERS`` advice."""

    async def asyncSetUp(self):
        self.s1, self.s2, self.s3 = FakeServer("leaf1"), FakeServer("leaf2"), FakeServer("leaf3")
        for s in (self.s1, self.s2, self.s3):
            await s.start()
        self.out = io.StringIO()
        self.settings = hc.Settings(
            servers=[("127.0.0.1", self.s1.port)],
            account="alice",
            password="pw",
            nick="alice",
            channel="#hydra",
            tls=False,
            cafile=None,
            insecure=False,
            say_every=3600,
            duration=0,
            verbose=False,
            auto=True,
        )
        self.client = hc.HydraClient(self.settings, out=self.out)

    async def asyncTearDown(self):
        await self.client.shutdown()
        for s in (self.s1, self.s2, self.s3):
            s.server.close()

    async def until(self, pred, what, tries=400):
        for _ in range(tries):
            if pred():
                return
            await asyncio.sleep(0.01)
        self.fail(f"{what}; output:\n{self.out.getvalue()}")

    def standby_on(self, server):
        c = self.client.conns.get(server.label())
        return c is not None and not c.closed.is_set() and c.role == hc.STANDBY

    async def test_attaches_in_advised_order_skipping_a_refusal(self):
        c = self.client
        self.s1.advice = [self.s2.label(), self.s3.label()]
        self.s2.attach_reply = "NOT_REACHABLE"
        await c.start_primary()
        c.schedule_reattach()
        await self.until(lambda: self.standby_on(self.s3), "standby on the second advised server")
        self.assertEqual(len(self.s2.attach_times), 1, "the first advised server was tried first")
        self.assertLess(self.s2.attach_times[0], self.s3.attach_times[0])
        self.assertIn("attach failed: NOT_REACHABLE", self.out.getvalue())
        self.assertIn(f"HYDRA SERVERS advice: {self.s2.label()} {self.s3.label()} (followed)", self.out.getvalue())
        # One standby is enough: the refusing server is not retried.
        await asyncio.sleep(1.5)
        self.assertEqual(len(self.s2.attach_times), 1)
        self.assertEqual(c.counters["advice"], 1)

    async def test_a_server_the_advice_no_longer_lists_is_not_retried(self):
        c = self.client
        self.s1.advice = [self.s2.label()]
        self.s2.attach_reply = "NOT_REACHABLE"
        await c.start_primary()
        c.schedule_reattach()
        await self.until(lambda: len(self.s2.attach_times) == 1, "first try")
        # The advice moves on to leaf3 (leaf2 is out of sight now): leaf2 is never tried again.
        self.s1.advise([self.s3.label()])
        await self.until(lambda: self.standby_on(self.s3), "standby on the new advice")
        await asyncio.sleep(1.5)
        self.assertEqual(len(self.s2.attach_times), 1, "not retried once the advice dropped it")

    async def test_retries_back_off_exponentially_and_reset_on_success(self):
        c = self.client
        c.backoff = hc.Backoff(hc.random.Random(7))
        self.s1.advice = [self.s2.label()]
        self.s2.attach_reply = "NOT_REACHABLE"
        await c.start_primary()
        c.schedule_reattach()
        await self.until(lambda: len(self.s2.attach_times) >= 3, "three tries", tries=800)
        t = self.s2.attach_times
        first, second = t[1] - t[0], t[2] - t[1]
        self.assertGreaterEqual(first, 0.75, t)
        self.assertGreaterEqual(second, 1.55, t)
        self.assertGreater(second, first)
        self.s2.attach_reply = None
        await self.until(lambda: self.standby_on(self.s2), "attached at last", tries=800)
        self.assertEqual(c.backoff.attempts(self.s2.label()), 0, "reset on success")

    async def test_a_lost_standby_is_replaced_from_the_advice(self):
        c = self.client
        self.s1.advice = [self.s2.label(), self.s3.label()]
        await c.start_primary()
        c.schedule_reattach()
        await self.until(lambda: self.standby_on(self.s2), "standby on leaf2")
        self.assertEqual(self.s3.attach_times, [])
        # leaf2's connection drops; the server re-advises without it (out of sight): the client moves to leaf3.
        self.s1.advise([self.s3.label()])
        for w in self.s2.writers:
            w.close()
        await self.until(lambda: self.standby_on(self.s3), "replaced on leaf3")
        self.assertIn("attached=2", c.summary())


if __name__ == "__main__":
    unittest.main()
