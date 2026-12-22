"""Тесты на локальных фальшивых прокси: python3 -m unittest discover tests"""
import argparse
import asyncio
import json
import os
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import proxytool as pt


async def pipe(r, w):
    try:
        while data := await r.read(4096):
            w.write(data)
            await w.drain()
    except OSError:
        pass
    finally:
        w.close()


async def start(handler):
    async def safe(r, w):
        try:
            await handler(r, w)
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            w.close()
    srv = await asyncio.start_server(safe, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def site(r, w):
    await r.readuntil(b"\r\n\r\n")
    w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")
    await w.drain()


class FakeMC:
    def __init__(self, fail_first=0):
        self.now = self.peak = self.hits = 0
        self.fail_first = fail_first

    async def __call__(self, r, w):
        self.hits += 1
        if self.hits <= self.fail_first:
            return
        self.now += 1
        self.peak = max(self.peak, self.now)
        try:
            await pt.read_packet(r, 5)
            await pt.read_packet(r, 5)
            await asyncio.sleep(0.05)
            st = json.dumps({"version": {"name": "t", "protocol": 774}, "players": {"online": 1, "max": 2},
                             "description": "motd"})
            w.write(pt.packet(0, pt.mcstr(st)))
            _, data = await pt.read_packet(r, 5)
            w.write(pt.packet(1, data))
            await w.drain()
        finally:
            self.now -= 1


def http_proxy(allowed):
    async def h(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        if not head.startswith(b"CONNECT "):
            w.write(b"HTTP/1.1 400 Bad\r\n\r\n")
            return
        port = int(head.split()[1].rsplit(b":", 1)[1])
        if port not in allowed:
            w.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            await w.drain()
            return
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"HTTP/1.1 200 OK\r\n\r\n")
        await asyncio.gather(pipe(r, w2), pipe(r2, w))
    return h


def socks5_proxy(allowed):
    async def h(r, w):
        if (await r.readexactly(1)) != b"\x05":
            return
        await r.readexactly((await r.readexactly(1))[0])
        w.write(b"\x05\x00")
        atyp = (await r.readexactly(4))[3]
        await r.readexactly(4 if atyp == 1 else (await r.readexactly(1))[0])
        port = struct.unpack(">H", await r.readexactly(2))[0]
        ok = port in allowed
        w.write(b"\x05" + (b"\x00" if ok else b"\x02") + b"\x00\x01" + bytes(6))
        await w.drain()
        if ok:
            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            await asyncio.gather(pipe(r, w2), pipe(r2, w))
    return h


def args(web, mc, **kw):
    d = dict(url=[f"https://127.0.0.1:{web}/"], mc=[f"127.0.0.1:{mc}"], protocols=["http", "socks5", "socks4"],
             concurrency=100, mc_concurrency=5, timeout=2, trust_hint=False, insecure=False, ip=False, expect=None,
             mc_join=False, mc_name=None, quiet=True, max_time=None, no_detect_mc=False)
    return argparse.Namespace(**{**d, **kw})


class CheckerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.mc = FakeMC()
        self.servers = []
        self.web_port = await self.up(site)
        self.mc_port = await self.up(self.mc)
        # сайт в тестах без TLS: подменяем https-запрос обычным, туннель остаётся настоящим
        self.orig = pt.http_through

        async def plain(p, proto, url, timeout, verify_tls=True, max_body=65536):
            r, w, ms = await pt.open_tunnel(p, proto, "127.0.0.1", self.web_port, timeout)
            try:
                w.write(b"GET / HTTP/1.1\r\n\r\n")
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout)
                return int(head.split()[1]), await r.read(), ms, ms
            finally:
                pt.close(w)
        pt.http_through = plain

    async def asyncTearDown(self):
        pt.http_through = self.orig
        for s in self.servers:
            s.close()

    async def up(self, handler):
        srv, port = await start(handler)
        self.servers.append(srv)
        return port

    async def check(self, *ports, hint=None, **kw):
        ch = pt.Checker(args(self.web_port, self.mc_port, **kw))
        return await ch.run([pt.Proxy("127.0.0.1", x, hint) for x in ports])

    async def test_site_only_http_proxy_is_kept(self):
        """Прокси пускает к сайту, но не на порт Minecraft."""
        res = await self.check(await self.up(http_proxy({self.web_port})))
        self.assertEqual([(r.proto, r.alive) for r in res], [("http", True)])
        self.assertFalse(list(res[0].mc.values())[0]["ok"])

    async def test_mc_only_socks5_proxy_is_kept(self):
        res = await self.check(await self.up(socks5_proxy({self.mc_port})))
        self.assertEqual([r.proto for r in res], ["socks5"])
        self.assertTrue(list(res[0].mc.values())[0]["ok"])

    async def test_wrong_hint(self):
        res = await self.check(await self.up(socks5_proxy({self.mc_port, self.web_port})), hint="http")
        self.assertEqual([r.proto for r in res], ["socks5"])

    async def test_plain_web_server_is_not_a_proxy(self):
        self.assertEqual(await self.check(self.web_port), [])
        self.assertEqual(self.mc.hits, 0)

    async def test_mc_retry_and_single_connection(self):
        port = await self.up(http_proxy({self.web_port, self.mc_port}))
        await self.check(port)
        self.assertEqual(self.mc.hits, 1)
        self.mc.hits, self.mc.fail_first = 0, 1
        res = await self.check(port)
        self.assertTrue(list(res[0].mc.values())[0]["ok"])

    async def test_mitm_proxy_is_dropped(self):
        async def bad(*a, **k):
            raise pt.ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED")
        pt.http_through = bad
        self.assertEqual(await self.check(await self.up(http_proxy({self.web_port, self.mc_port}))), [])

    async def test_mc_concurrency_limit(self):
        h = http_proxy({self.web_port, self.mc_port})
        res = await self.check(*[await self.up(h) for _ in range(30)])
        self.assertEqual(len(res), 30)
        self.assertLessEqual(self.mc.peak, 5)


class TlsLeakTest(unittest.IsolatedAsyncioTestCase):
    async def test_socket_closed_when_tls_fails(self):
        closed = asyncio.Event()

        async def h(r, w):
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await r.read(10)
            w.write(b"this is not tls at all, sorry\r\n\r\n")
            await w.drain()
            while await r.read(4096):
                pass
            closed.set()
        srv, port = await start(h)
        writers, orig = [], pt.open_tunnel

        async def spy(*a):
            out = await orig(*a)
            writers.append(out[1])
            return out
        pt.open_tunnel = spy
        try:
            with self.assertRaises(Exception):
                await pt.http_through(pt.Proxy("127.0.0.1", port), "http", "https://127.0.0.1/", 2)
        finally:
            pt.open_tunnel = orig
            srv.close()
        self.assertTrue(writers[0].is_closing())


class OutputTest(unittest.TestCase):
    def res(self, addr, ms=100, mc=True, site=True):
        return pt.Result(addr, "http", True, 1, checks={"https://g/": {"ok": site, "ms": ms}},
                         mc={"m:1": {"ok": mc, "ping_ms": ms}})

    def save(self, results, **kw):
        with tempfile.TemporaryDirectory() as d:
            pt.save(results, d, **kw)
            return {n: open(os.path.join(d, n)).read() for n in os.listdir(d)}

    def test_best_skips_slow_and_partial(self):
        out = self.save([self.res("1.1.1.1:1"), self.res("2.2.2.2:2", ms=9000), self.res("3.3.3.3:3", site=False)])
        self.assertEqual(out["best.txt"], "http://1.1.1.1:1\n")
        self.assertEqual(len(out["all.txt"].split()), 3)
        self.assertEqual(len(json.loads(out["results.json"])), 3)

    def test_best_survives_target_outage(self):
        out = self.save([self.res("1.1.1.1:1", mc=False), self.res("2.2.2.2:2", mc=False)])
        self.assertEqual(len(out["best.txt"].split()), 2)

    def test_history(self):
        now = int(time.time())
        hist = {"1.1.1.1:1": {"proto": "http", "streak": 2, "last": now - 9},
                "2.2.2.2:2": {"proto": "http", "streak": 5, "last": now - 9},
                "3.3.3.3:3": {"proto": "http", "streak": 5, "last": now - 9 * 86400},
                "4.4.4.4:4": {"proto": "http", "streak": 5, "last": now - 9}}
        r = self.res("1.1.1.1:1")
        new = pt.update_history(hist, [r], {"1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3"})
        self.assertEqual({k: v["streak"] for k, v in new.items()}, {"1.1.1.1:1": 3, "2.2.2.2:2": 0, "4.4.4.4:4": 5})
        out = self.save([r], history=new, origins={"1.1.1.1:1": {"src"}})
        self.assertEqual(out["stable.txt"], "http://1.1.1.1:1\n")
        self.assertEqual(json.loads(out["stats.json"])["sources"]["src"], {"total": 1, "alive": 1, "best": 1})

    def test_parse(self):
        got = pt.parse_proxies("10.0.0.1:80 999.1.1.1:80 8.8.8.8:80 socks5://u:p@8.8.4.4:1080")
        self.assertEqual([p.full for p in got], ["8.8.8.8:80", "u:p@8.8.4.4:1080"])


if __name__ == "__main__":
    unittest.main()
