#!/usr/bin/env python3
"""
proxytool — асинхронный скрапер и чекер прокси (только stdlib, Python 3.11+).

  Скрап:   архивы checkerproxy.net (+ опционально публичные GitHub-списки)
  Чек:     HTTP / SOCKS4 / SOCKS5 (автоопределение), проверка на любые сайты
           (google.com и т.д.), пинг Minecraft-сервера через прокси
           (Server List Ping) и опционально проверка входа (login).

Примеры:
  python3 proxytool.py run                                   # скрап за 3 дня + чек
  python3 proxytool.py run --days 7 --mc mc.showtime.su
  python3 proxytool.py run --url google.com --url discord.com --mc mc.showtime.su --mc-join
  python3 proxytool.py scrape --days 14 --extra -o proxies.txt
  python3 proxytool.py check proxies.txt -p socks5 -t 6 -c 800 --mc mc.showtime.su
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
import urllib.request
import uuid
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
CHECKERPROXY_API = "https://checkerproxy.net/v1/landing/archive/{date}?page=1&perPage=20"

# Доп. источники (--extra). Протокол в ключе — подсказка; чекер всё равно определяет сам.
EXTRA_SOURCES = {
    "http": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
        "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text",
    ],
    "socks4": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
    ],
    "socks5": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    ],
}

PROXY_RE = re.compile(
    r"(?:(?P<scheme>https?|socks4a?|socks5h?)://)?"
    r"(?:(?P<user>[^:@\s/]+):(?P<pw>[^@\s/]+)@)?"
    r"(?P<host>(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"
    r":(?P<port>\d{2,5})"
)

C = {"g": "\033[32m", "r": "\033[31m", "y": "\033[33m", "c": "\033[36m", "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}
if not sys.stderr.isatty() or os.environ.get("NO_COLOR"):
    C = {k: "" for k in C}


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ─────────────────────────────── модель ────────────────────────────────

@dataclass(frozen=True)
class Proxy:
    host: str
    port: int
    proto: str | None = None  # http / socks4 / socks5 / None = автоопределение
    user: str | None = None
    pw: str | None = None

    @property
    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    def url(self, proto: str) -> str:
        auth = f"{self.user}:{self.pw}@" if self.user else ""
        return f"{proto}://{auth}{self.addr}"


def parse_proxies(text: str, hint: str | None = None) -> list[Proxy]:
    out = []
    for m in PROXY_RE.finditer(text):
        port = int(m["port"])
        if not 0 < port < 65536:
            continue
        host = m["host"].strip("[]")
        scheme = m["scheme"]
        if scheme:
            scheme = {"https": "http", "socks4a": "socks4", "socks5h": "socks5"}.get(scheme, scheme)
        out.append(Proxy(host, port, scheme or hint, m["user"], m["pw"]))
    return out


@dataclass
class Result:
    proxy: str
    proto: str | None = None
    alive: bool = False
    connect_ms: float | None = None
    exit_ip: str | None = None
    country: str | None = None
    checks: dict = field(default_factory=dict)
    mc: dict | None = None
    score: int = 0


# ─────────────────────────────── скрапер ───────────────────────────────

def http_get(url: str, timeout: float = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


async def scrape(days: int, start: dt.date | None, extra: bool, only_extra: bool = False) -> list[Proxy]:
    found: dict[tuple, Proxy] = {}

    def add(lst: list[Proxy]) -> int:
        n = 0
        for p in lst:
            k = (p.host, p.port)
            if k not in found:
                found[k] = p
                n += 1
            elif p.proto and not found[k].proto:
                found[k] = p
        return n

    async def fetch(label: str, url: str, parser):
        try:
            data = await asyncio.to_thread(http_get, url)
            lst = parser(data)
            new = add(lst)
            log(f"  {C['g']}✓{C['x']} {label:<40} {len(lst):>6} шт  (+{new} новых)")
        except Exception as e:
            log(f"  {C['r']}✗{C['x']} {label:<40} {type(e).__name__}: {e}")

    def parse_archive(data: bytes) -> list[Proxy]:
        j = json.loads(data)
        lst = (j.get("data") or {}).get("proxyList") or []
        return parse_proxies("\n".join(lst))

    tasks = []
    if not only_extra:
        start = start or dt.date.today()
        log(f"{C['b']}[scrape]{C['x']} checkerproxy.net архив: {days} дн. начиная с {start}")
        for i in range(days):
            d = (start - dt.timedelta(days=i)).isoformat()
            tasks.append(fetch(f"checkerproxy.net/archive/{d}", CHECKERPROXY_API.format(date=d), parse_archive))
    if extra or only_extra:
        log(f"{C['b']}[scrape]{C['x']} доп. публичные источники")
        for proto, urls in EXTRA_SOURCES.items():
            for u in urls:
                short = u.split("//", 1)[1][:34]
                tasks.append(fetch(f"[{proto}] {short}", u,
                                   lambda b, p=proto: parse_proxies(b.decode(errors="ignore"), p)))
    await asyncio.gather(*tasks)
    log(f"{C['b']}[scrape]{C['x']} всего уникальных: {C['c']}{len(found)}{C['x']}")
    return list(found.values())


# ───────────────────────────── туннели ─────────────────────────────────

class ProxyError(Exception):
    pass


class ConnectFail(Exception):
    """Сам прокси недоступен (TCP) — пробовать другие протоколы бессмысленно."""


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


_dns_cache: dict[str, str] = {}


async def resolve4(host: str) -> str:
    if _is_ip(host):
        return host
    if host not in _dns_cache:
        info = await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        _dns_cache[host] = info[0][4][0]
    return _dns_cache[host]


async def open_tunnel(p: Proxy, proto: str, dhost: str, dport: int, timeout: float):
    """Открывает TCP-туннель через прокси к dhost:dport. Возвращает (reader, writer, ms_до_прокси)."""
    t0 = time.perf_counter()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(p.host, p.port), timeout)
    except (OSError, asyncio.TimeoutError) as e:
        raise ConnectFail(str(e) or type(e).__name__) from None
    conn_ms = (time.perf_counter() - t0) * 1000
    try:
        if proto == "socks5":
            methods = b"\x00\x02" if p.user else b"\x00"
            w.write(b"\x05" + bytes([len(methods)]) + methods)
            await w.drain()
            ver, meth = await asyncio.wait_for(r.readexactly(2), timeout)
            if ver != 5:
                raise ProxyError("не socks5")
            if meth == 2:
                u, pw = (p.user or "").encode(), (p.pw or "").encode()
                w.write(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
                await w.drain()
                if (await asyncio.wait_for(r.readexactly(2), timeout))[1] != 0:
                    raise ProxyError("socks5 auth fail")
            elif meth != 0:
                raise ProxyError("socks5 метод отклонён")
            if _is_ip(dhost):
                ip = ipaddress.ip_address(dhost)
                atyp = b"\x01" if ip.version == 4 else b"\x04"
                a = atyp + ip.packed
            else:
                hb = dhost.encode()
                a = b"\x03" + bytes([len(hb)]) + hb
            w.write(b"\x05\x01\x00" + a + struct.pack(">H", dport))
            await w.drain()
            hdr = await asyncio.wait_for(r.readexactly(4), timeout)
            if hdr[0] != 5:
                raise ProxyError("не socks5")
            if hdr[1] != 0:
                raise ProxyError(f"socks5 rep={hdr[1]}")
            n = {1: 4, 4: 16}.get(hdr[3])
            if n is None:
                n = (await r.readexactly(1))[0]
            await asyncio.wait_for(r.readexactly(n + 2), timeout)

        elif proto == "socks4":
            ip = await resolve4(dhost)
            uid = (p.user or "").encode()
            w.write(b"\x04\x01" + struct.pack(">H", dport) + socket.inet_aton(ip) + uid + b"\x00")
            await w.drain()
            resp = await asyncio.wait_for(r.readexactly(8), timeout)
            if resp[0] != 0:
                raise ProxyError("не socks4")
            if resp[1] != 0x5A:
                raise ProxyError(f"socks4 rep={resp[1]}")

        elif proto == "http":
            auth = ""
            if p.user:
                import base64
                auth = "Proxy-Authorization: Basic " + base64.b64encode(f"{p.user}:{p.pw}".encode()).decode() + "\r\n"
            w.write(f"CONNECT {dhost}:{dport} HTTP/1.1\r\nHost: {dhost}:{dport}\r\nUser-Agent: {UA}\r\n{auth}\r\n".encode())
            await w.drain()
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout)
            line = head.split(b"\r\n", 1)[0].decode(errors="ignore")
            if not line.startswith("HTTP/"):
                raise ProxyError("не http")
            code = line.split(" ", 2)[1] if " " in line else "?"
            if code != "200":
                raise ProxyError(f"CONNECT {code}")
        else:
            raise ValueError(proto)
    except BaseException:
        w.close()
        raise
    return r, w, conn_ms


def close(w):
    try:
        w.close()
    except Exception:
        pass


# ──────────────────────────── HTTP-проверки ────────────────────────────

_ssl_ctx = ssl.create_default_context()
_ssl_ctx_insecure = ssl._create_unverified_context()


def norm_url(u: str) -> str:
    if "://" not in u:
        u = "https://" + u
    s = urlsplit(u)
    return u if s.path else u + "/"


async def http_through(p: Proxy, proto: str, url: str, timeout: float, verify_tls: bool = True,
                       max_body: int = 65536) -> tuple[int, bytes, float, float]:
    """GET url через прокси. Возвращает (status, body, ms_до_прокси, ms_всего)."""
    s = urlsplit(url)
    host = s.hostname
    https = s.scheme == "https"
    port = s.port or (443 if https else 80)
    path = (s.path or "/") + (f"?{s.query}" if s.query else "")
    t0 = time.perf_counter()

    if proto == "http" and not https:
        # обычный HTTP-прокси: absolute-URI запрос без CONNECT
        r, w = await asyncio.wait_for(asyncio.open_connection(p.host, p.port), timeout)
        conn_ms = (time.perf_counter() - t0) * 1000
        target = url
    else:
        r, w, conn_ms = await open_tunnel(p, proto, host, port, timeout)
        target = path
        if https:
            ctx = _ssl_ctx if verify_tls else _ssl_ctx_insecure
            await asyncio.wait_for(w.start_tls(ctx, server_hostname=host), timeout)
    try:
        w.write((f"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
                 f"Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
        await w.drain()
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout)
        status_line = head.split(b"\r\n", 1)[0].decode(errors="ignore")
        if not status_line.startswith("HTTP/"):
            raise ProxyError("битый ответ")
        status = int(status_line.split(" ", 2)[1])
        body = b""
        try:
            while len(body) < max_body:
                chunk = await asyncio.wait_for(r.read(8192), timeout)
                if not chunk:
                    break
                body += chunk
        except (asyncio.TimeoutError, ConnectionError, ssl.SSLError):
            pass
        return status, body, conn_ms, (time.perf_counter() - t0) * 1000
    finally:
        close(w)


# ───────────────────────────── Minecraft ───────────────────────────────

def varint(n: int) -> bytes:
    n &= 0xFFFFFFFF
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def mcstr(s: str) -> bytes:
    b = s.encode()
    return varint(len(b)) + b


def packet(pid: int, payload: bytes) -> bytes:
    body = varint(pid) + payload
    return varint(len(body)) + body


async def read_varint(r, timeout) -> int:
    n = shift = 0
    for _ in range(5):
        b = (await asyncio.wait_for(r.readexactly(1), timeout))[0]
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n - (1 << 32) if n & 0x80000000 else n
        shift += 7
    raise ProxyError("varint too long")


def parse_varint(buf: bytes, i: int = 0) -> tuple[int, int]:
    n = shift = 0
    while True:
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, i
        shift += 7


async def read_packet(r, timeout) -> tuple[int, bytes]:
    ln = await read_varint(r, timeout)
    if not 0 < ln < 2_100_000:
        raise ProxyError(f"плохая длина пакета {ln}")
    data = await asyncio.wait_for(r.readexactly(ln), timeout)
    pid, i = parse_varint(data)
    return pid, data[i:]


def chat_to_text(c) -> str:
    if isinstance(c, str):
        return re.sub(r"§.", "", c)
    if isinstance(c, list):
        return "".join(chat_to_text(x) for x in c)
    if isinstance(c, dict):
        return chat_to_text(c.get("text", "")) + chat_to_text(c.get("translate", "") if not c.get("text") else "") \
            + "".join(chat_to_text(x) for x in c.get("extra", []))
    return ""


def resolve_srv(host: str) -> tuple[str, int] | None:
    """Мини-резолвер SRV _minecraft._tcp.<host> через UDP DNS (1.1.1.1)."""
    try:
        qname = f"_minecraft._tcp.{host}"
        tid = random.randint(0, 65535)
        q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
        q += b"".join(bytes([len(x)]) + x.encode() for x in qname.split(".")) + b"\x00" + struct.pack(">HH", 33, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(q, ("1.1.1.1", 53))
        resp = s.recv(2048)
        s.close()
        an = struct.unpack(">H", resp[6:8])[0]
        i = 12 + len(q) - 12  # пропускаем question

        def name(i):
            labels = []
            while True:
                ln = resp[i]
                if ln & 0xC0 == 0xC0:
                    ptr = struct.unpack(">H", resp[i:i + 2])[0] & 0x3FFF
                    labels.append(name(ptr)[0])
                    return ".".join(labels), i + 2
                if ln == 0:
                    return ".".join(labels), i + 1
                labels.append(resp[i + 1:i + 1 + ln].decode())
                i += 1 + ln

        for _ in range(an):
            _, i = name(i)
            typ, _, _, rdlen = struct.unpack(">HHIH", resp[i:i + 10])
            i += 10
            if typ == 33:
                _, _, port = struct.unpack(">HHH", resp[i:i + 6])
                target, _ = name(i + 6)
                return target.rstrip("."), port
            i += rdlen
    except Exception:
        pass
    return None


@dataclass
class MCTarget:
    host: str          # то, что шлём в handshake
    conn_host: str     # куда реально подключаемся
    port: int


def mc_target(spec: str) -> MCTarget:
    if ":" in spec:
        h, p = spec.rsplit(":", 1)
        return MCTarget(h, h, int(p))
    srv = resolve_srv(spec)
    if srv:
        log(f"  SRV {spec} → {srv[0]}:{srv[1]}")
        return MCTarget(spec, srv[0], srv[1])
    return MCTarget(spec, spec, 25565)


async def mc_status(p: Proxy, proto: str, t: MCTarget, timeout: float, protocol: int = -1) -> dict:
    t0 = time.perf_counter()
    r, w, conn_ms = await open_tunnel(p, proto, t.conn_host, t.port, timeout)
    try:
        w.write(packet(0x00, varint(protocol) + mcstr(t.host) + struct.pack(">H", t.port) + varint(1)))
        w.write(packet(0x00, b""))
        await w.drain()
        pid, data = await read_packet(r, timeout)
        if pid != 0x00:
            raise ProxyError(f"неожиданный пакет {pid}")
        ln, i = parse_varint(data)
        st = json.loads(data[i:i + ln].decode(errors="ignore"))
        status_ms = (time.perf_counter() - t0) * 1000
        # ping/pong — реальная задержка до сервера через прокси
        ping_ms = None
        try:
            payload = int(time.time() * 1000)
            tp = time.perf_counter()
            w.write(packet(0x01, struct.pack(">q", payload)))
            await w.drain()
            pid, data = await read_packet(r, timeout)
            if pid == 0x01:
                ping_ms = (time.perf_counter() - tp) * 1000
        except Exception:
            pass
        players = st.get("players") or {}
        return {
            "ok": True,
            "ping_ms": round(ping_ms or status_ms, 1),
            "version": (st.get("version") or {}).get("name"),
            "protocol": (st.get("version") or {}).get("protocol"),
            "online": players.get("online"),
            "max": players.get("max"),
            "motd": chat_to_text(st.get("description", ""))[:120].replace("\n", " | "),
        }
    finally:
        close(w)


async def mc_join(p: Proxy, proto: str, t: MCTarget, protocol: int, name: str, timeout: float) -> dict:
    """Handshake(login) + Login Start и чтение первого ответа: пустит ли сервер с этого IP."""
    r, w, _ = await open_tunnel(p, proto, t.conn_host, t.port, timeout)
    try:
        w.write(packet(0x00, varint(protocol) + mcstr(t.host) + struct.pack(">H", t.port) + varint(2)))
        uid = uuid.uuid3(uuid.NAMESPACE_OID, "OfflinePlayer:" + name).bytes
        if protocol >= 764:
            body = mcstr(name) + uid
        elif protocol >= 761:
            body = mcstr(name) + b"\x01" + uid
        elif protocol == 760:
            body = mcstr(name) + b"\x00" + b"\x01" + uid
        elif protocol == 759:
            body = mcstr(name) + b"\x00"
        else:
            body = mcstr(name)
        w.write(packet(0x00, body))
        await w.drain()
        pid, data = await read_packet(r, timeout * 1.5)
        if pid == 0x00:
            try:
                ln, i = parse_varint(data)
                raw = data[i:i + ln].decode(errors="ignore")
                try:
                    reason = chat_to_text(json.loads(raw))
                except Exception:
                    reason = raw
            except Exception:
                reason = "?"
            return {"join": False, "kick": reason.strip()[:200]}
        names = {1: "encryption(online-mode)", 2: "login_success", 3: "set_compression", 4: "plugin_request"}
        return {"join": True, "stage": names.get(pid, f"pkt_{pid}")}
    finally:
        close(w)


# ───────────────────────────── чекер ───────────────────────────────────

IP_SERVICE = "http://ip-api.com/json/?fields=query,countryCode"


class Checker:
    def __init__(self, a):
        self.a = a
        self.urls = [norm_url(u) for u in (a.url or ["https://www.google.com/"])]
        self.mc = [mc_target(m) for m in (a.mc or [])]
        self.mc_proto_ver: dict[str, int] = {}
        self.protos = a.protocols
        self.sem = asyncio.Semaphore(a.concurrency)
        self.done = 0
        self.alive = 0
        self.mc_ok = 0
        self.total = 0
        self.t_start = 0.0
        self.results: list[Result] = []

    async def detect(self, p: Proxy) -> tuple[str, float] | None:
        """Определяем протокол рукопожатием до первой цели."""
        if self.mc and not self.a.no_detect_mc:
            dh, dp = self.mc[0].conn_host, self.mc[0].port
        else:
            s = urlsplit(self.urls[0])
            dh, dp = s.hostname, s.port or (443 if s.scheme == "https" else 80)
        order = [p.proto] if (p.proto and self.a.trust_hint) else self.protos
        if p.proto and p.proto in self.protos and not self.a.trust_hint:
            order = [p.proto] + [x for x in self.protos if x != p.proto]
        for proto in order:
            try:
                r, w, ms = await open_tunnel(p, proto, dh, dp, self.a.timeout)
                close(w)
                return proto, ms
            except ConnectFail:
                return None  # порт закрыт/недоступен — другие протоколы не помогут
            except Exception:
                pass
        return None

    async def check_one(self, p: Proxy):
        async with self.sem:
            res = Result(proxy=p.addr)
            try:
                det = await self.detect(p)
                if det:
                    res.proto, res.connect_ms = det[0], round(det[1], 1)
                    await self.run_checks(p, res)
            except Exception:
                pass
            self.done += 1
            if res.alive:
                self.alive += 1
                self.results.append(res)
                self.print_hit(res)
            if res.mc and any(v.get("ok") for v in res.mc.values()):
                self.mc_ok += 1

    async def run_checks(self, p: Proxy, res: Result):
        a, proto = self.a, res.proto
        jobs = {}
        for u in self.urls:
            jobs[("url", u)] = http_through(p, proto, u, a.timeout, verify_tls=not a.insecure)
        for m in self.mc:
            jobs[("mc", f"{m.host}:{m.port}")] = mc_status(p, proto, m, a.timeout)
        if a.ip:
            jobs[("ip", "")] = http_through(p, proto, IP_SERVICE, a.timeout)
        keys = list(jobs)
        cap = a.timeout * 2.5  # общий лимит на одну проверку
        outs = await asyncio.gather(*(asyncio.wait_for(j, cap) for j in jobs.values()), return_exceptions=True)
        mc_res = {}
        for (kind, name), o in zip(keys, outs):
            err = None if not isinstance(o, BaseException) else (str(o) or type(o).__name__)[:80]
            if kind == "url":
                if err:
                    res.checks[name] = {"ok": False, "err": err}
                else:
                    status, body, _, total = o
                    ok = status < 400 and (not a.expect or a.expect.encode() in body)
                    res.checks[name] = {"ok": ok, "status": status, "ms": round(total, 1)}
            elif kind == "mc":
                mc_res[name] = {"ok": False, "err": err} if err else o
            elif kind == "ip" and not err:
                try:
                    status, body, _, _ = o
                    j = json.loads(body.decode(errors="ignore")[body.find(b"{"):])
                    res.exit_ip, res.country = j.get("query"), j.get("countryCode")
                except Exception:
                    pass
        if a.mc_join:
            for m in self.mc:
                key = f"{m.host}:{m.port}"
                st = mc_res.get(key)
                if st and st.get("ok"):
                    try:
                        name = a.mc_name or f"Player{random.randint(1000, 99999)}"
                        st.update(await mc_join(p, proto, m, st.get("protocol") or 767, name, a.timeout))
                    except Exception as e:
                        st.update({"join": False, "kick": f"err: {(str(e) or type(e).__name__)[:60]}"})
        res.mc = mc_res or None

        url_ok = sum(1 for c in res.checks.values() if c["ok"])
        mc_ok = sum(1 for c in mc_res.values() if c.get("ok"))
        res.alive = (url_ok + mc_ok) > 0
        # score: чем больше прошёл проверок и меньше задержка — тем лучше
        lat = [c["ms"] for c in res.checks.values() if c.get("ok")] + \
              [c["ping_ms"] for c in mc_res.values() if c.get("ok")]
        avg = sum(lat) / len(lat) if lat else 99999
        joins = sum(1 for c in mc_res.values() if c.get("join"))
        res.score = int(url_ok * 1000 + mc_ok * 1500 + joins * 2000 - min(avg, 9999) / 10)

    def print_hit(self, r: Result):
        if self.a.quiet:
            return
        parts = []
        for u, c in r.checks.items():
            host = urlsplit(u).hostname
            parts.append(f"{C['g'] if c['ok'] else C['r']}{host}{C['x']}"
                         + (f" {c['ms']:.0f}ms" if c.get("ms") and c["ok"] else ""))
        for m, c in (r.mc or {}).items():
            if c.get("ok"):
                j = ""
                if "join" in c:
                    j = f" {C['g']}JOIN✓{C['x']}" if c["join"] else f" {C['y']}KICK{C['x']}"
                parts.append(f"{C['g']}MC{C['x']} {c['ping_ms']:.0f}ms {c.get('online')}/{c.get('max')}{j}")
            else:
                parts.append(f"{C['r']}MC✗{C['x']}")
        geo = f" {r.country}" if r.country else ""
        self.clear_line()
        log(f"{C['g']}●{C['x']} {r.proto:<6} {r.proxy:<22}{geo:<4} " + "  ".join(parts))

    def clear_line(self):
        if sys.stderr.isatty():
            sys.stderr.write("\r\033[K")

    async def progress(self):
        while True:
            await asyncio.sleep(0.5)
            if sys.stderr.isatty():
                el = time.perf_counter() - self.t_start
                rate = self.done / el if el else 0
                eta = (self.total - self.done) / rate if rate else 0
                pct = self.done * 100 / max(self.total, 1)
                sys.stderr.write(f"\r\033[K{C['d']}[{pct:5.1f}%] {self.done}/{self.total}  живых {self.alive}"
                                 f"  MC {self.mc_ok}  {rate:.0f}/с  ETA {eta:.0f}с{C['x']}")
                sys.stderr.flush()

    async def run(self, proxies: list[Proxy]) -> list[Result]:
        self.total = len(proxies)
        log(f"{C['b']}[check]{C['x']} {self.total} прокси | протоколы: {','.join(self.protos)} | "
            f"потоков {self.a.concurrency} | таймаут {self.a.timeout}с")
        log(f"         сайты: {', '.join(self.urls)}" + (f" | MC: {', '.join(m.host + ':' + str(m.port) for m in self.mc)}" if self.mc else "")
            + (" (+join)" if self.a.mc_join else ""))
        self.t_start = time.perf_counter()
        prog = asyncio.create_task(self.progress())
        random.shuffle(proxies)
        # создаём задачи пачками, чтобы не держать сотни тысяч корутин в памяти
        pending = set()
        deadline = self.t_start + self.a.max_time if self.a.max_time else None
        stopped = False
        for p in proxies:
            if deadline and time.perf_counter() > deadline:
                stopped = True
                break
            pending.add(asyncio.create_task(self.check_one(p)))
            if len(pending) >= self.a.concurrency * 2:
                _, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        if pending:
            left = max(deadline - time.perf_counter(), self.a.timeout * 3) if deadline else None
            _, pending = await asyncio.wait(pending, timeout=left)
            for t in pending:
                t.cancel()
            stopped = stopped or bool(pending)
        if stopped:
            self.clear_line()
            log(f"{C['y']}[check] достигнут --max-time {self.a.max_time}с — проверено {self.done} из {self.total}{C['x']}")
        prog.cancel()
        self.clear_line()
        el = time.perf_counter() - self.t_start
        log(f"{C['b']}[check]{C['x']} готово за {el:.0f}с: живых {C['g']}{self.alive}{C['x']} из {self.total}, "
            f"работают с MC: {C['g']}{self.mc_ok}{C['x']}")
        return sorted(self.results, key=lambda r: -r.score)


# ───────────────────────────── вывод ───────────────────────────────────

def save(results: list[Result], outdir: str, urls: list[str], mcs: list[MCTarget]):
    os.makedirs(outdir, exist_ok=True)
    files: dict[str, list[str]] = {}

    def put(name, line):
        files.setdefault(name, []).append(line)

    for r in results:
        put("all.txt", r.proxy)
        put("all_with_proto.txt", f"{r.proto}://{r.proxy}")
        put(f"{r.proto}.txt", r.proxy)
        for u, c in r.checks.items():
            if c["ok"]:
                put(f"site_{urlsplit(u).hostname}.txt", f"{r.proto}://{r.proxy}")
        for m, c in (r.mc or {}).items():
            if c.get("ok"):
                put(f"mc_{m.replace(':', '_')}.txt", f"{r.proto}://{r.proxy}")
                put(f"mc_{r.proto}.txt", r.proxy)
            if c.get("join"):
                put(f"mc_join_{m.replace(':', '_')}.txt", f"{r.proto}://{r.proxy}")
        # «золотые» — прошли вообще все проверки
        if all(c["ok"] for c in r.checks.values()) and all(c.get("ok") for c in (r.mc or {}).values()):
            put("best.txt", f"{r.proto}://{r.proxy}")

    for name in list(os.listdir(outdir)):
        if name.endswith(".txt") or name == "results.json":
            os.remove(os.path.join(outdir, name))
    for name, lines in files.items():
        with open(os.path.join(outdir, name), "w") as f:
            f.write("\n".join(lines) + "\n")
    with open(os.path.join(outdir, "results.json"), "w") as f:
        json.dump([asdict(r) for r in results], f, ensure_ascii=False, indent=1)

    log(f"{C['b']}[save]{C['x']} → {outdir}/")
    for name in sorted(files):
        log(f"   {name:<36} {len(files[name]):>6}")


def print_top(results: list[Result], n: int):
    if not results or n <= 0:
        return
    log(f"\n{C['b']}ТОП-{min(n, len(results))}{C['x']}")
    for r in results[:n]:
        url_ok = sum(c["ok"] for c in r.checks.values())
        mc = [c for c in (r.mc or {}).values() if c.get("ok")]
        mcs = f"MC {mc[0]['ping_ms']:.0f}ms" + (" join" if mc[0].get("join") else "") if mc else ""
        log(f"  {r.proto:<6} {r.proxy:<22} сайтов {url_ok}/{len(r.checks)}  {mcs}  {r.country or ''}")


# ───────────────────────────── CLI ─────────────────────────────────────

def add_check_args(p):
    p.add_argument("-p", "--protocols", default="http,socks5,socks4",
                   help="какие протоколы пробовать (через запятую), по умолч. http,socks5,socks4")
    p.add_argument("-u", "--url", action="append",
                   help="сайт для проверки (можно несколько): google.com, https://discord.com/ ... (по умолч. google.com)")
    p.add_argument("--expect", help="строка, которая должна быть в ответе сайта")
    p.add_argument("-m", "--mc", action="append", help="Minecraft-сервер host[:port] (можно несколько), напр. mc.showtime.su")
    p.add_argument("--mc-join", action="store_true",
                   help="дополнительно пробовать логин (Login Start) — проверяет, не банит ли сервер IP прокси")
    p.add_argument("--mc-name", help="ник для --mc-join (по умолч. случайный)")
    p.add_argument("--no-detect-mc", action="store_true", help="определять протокол по сайту, а не по MC-серверу")
    p.add_argument("--trust-hint", action="store_true", help="не перебирать протоколы, если он указан в списке")
    p.add_argument("--ip", action="store_true", help="узнать внешний IP и страну прокси (ip-api.com)")
    p.add_argument("--insecure", action="store_true", help="не проверять TLS-сертификаты сайтов")
    p.add_argument("-t", "--timeout", type=float, default=8.0, help="таймаут на операцию, сек (по умолч. 8)")
    p.add_argument("-c", "--concurrency", type=int, default=500, help="одновременных проверок (по умолч. 500)")
    p.add_argument("-o", "--out", default="results", help="папка для результатов (по умолч. results)")
    p.add_argument("--top", type=int, default=15, help="показать топ N в конце")
    p.add_argument("-q", "--quiet", action="store_true", help="не печатать каждый живой прокси")
    p.add_argument("--limit", type=int, help="проверить только первые N (для теста)")
    p.add_argument("--max-time", type=int, help="ограничить проверку N секундами и сохранить найденное (для CI)")


def add_scrape_args(p):
    p.add_argument("-d", "--days", type=int, default=3, help="сколько дней архива checkerproxy.net (по умолч. 3)")
    p.add_argument("--date", help="с какой даты считать назад (YYYY-MM-DD, по умолч. сегодня)")
    p.add_argument("--extra", action="store_true", help="также брать публичные GitHub/proxyscrape списки")
    p.add_argument("--only-extra", action="store_true", help="только доп. источники, без checkerproxy")


def main():
    ap = argparse.ArgumentParser(description="Скрапер + чекер прокси (checkerproxy.net архивы, сайты, Minecraft)",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scrape", help="только собрать прокси")
    add_scrape_args(s)
    s.add_argument("-o", "--out", default="proxies.txt")

    c = sub.add_parser("check", help="проверить прокси из файла(ов)")
    c.add_argument("files", nargs="+", help="файлы со списками (ip:port, socks5://ip:port, user:pass@ip:port)")
    add_check_args(c)

    r = sub.add_parser("run", help="собрать и сразу проверить")
    add_scrape_args(r)
    add_check_args(r)

    a = ap.parse_args()
    if hasattr(a, "protocols"):
        a.protocols = [x.strip().replace("socks4a", "socks4").replace("https", "http")
                       for x in a.protocols.split(",") if x.strip()]

    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 1 << 20), hard))
    except Exception:
        pass

    async def go():
        start = dt.date.fromisoformat(a.date) if getattr(a, "date", None) else None
        if a.cmd == "scrape":
            ps = await scrape(a.days, start, a.extra, a.only_extra)
            with open(a.out, "w") as f:
                f.write("\n".join((f"{p.proto}://" if p.proto else "") + p.addr for p in ps) + "\n")
            log(f"сохранено → {a.out}")
            return
        if a.cmd == "run":
            ps = await scrape(a.days, start, a.extra, a.only_extra)
        else:
            ps, seen = [], set()
            for fn in a.files:
                with open(fn, errors="ignore") as f:
                    for p in parse_proxies(f.read()):
                        if (p.host, p.port) not in seen:
                            seen.add((p.host, p.port))
                            ps.append(p)
            log(f"{C['b']}[load]{C['x']} {len(ps)} уникальных из {len(a.files)} файл(ов)")
        if a.limit:
            random.shuffle(ps)
            ps = ps[:a.limit]
        if not ps:
            log("нет прокси для проверки")
            return
        ch = Checker(a)
        try:
            results = await ch.run(ps)
        except asyncio.CancelledError:
            log(f"\n{C['y']}прервано — сохраняю то, что успели найти{C['x']}")
            results = sorted(ch.results, key=lambda r: -r.score)
        save(results, a.out, ch.urls, ch.mc)
        print_top(results, a.top)

    try:
        asyncio.run(go())
    except KeyboardInterrupt:
        log("\nпрервано")


if __name__ == "__main__":
    main()
