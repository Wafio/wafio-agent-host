"""The network of the lab: a veth pair into a namespace, and packets across it.

Run as a program it is the far end: one JSON request a line on stdin, one JSON answer a line on stdout.
"""

import json
import os
import random
import select
import socket
import struct
import subprocess
import sys
import threading
import time

HOST = "198.18.50.1"
HOST6 = "fd00:50::1"
PEER = {n: "198.18.50.%d" % n for n in range(2, 8)}
PEER6 = {n: "fd00:50::%d" % n for n in (2, 3)}
WAIT = 0.7  # under the first SYN retransmission, so a dropped packet is a failed probe


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def listener(address, port, kind):
    sock = socket.socket(family(address), kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if ":" in address:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((address, port))
    if kind == socket.SOCK_STREAM:
        sock.listen(128)
    return sock


def serve_tcp(address, port):
    """Greets with "ok" and then echoes."""
    server = listener(address, port, socket.SOCK_STREAM)

    def handle(conn):
        with conn:
            try:
                conn.sendall(b"ok")
                while True:
                    data = conn.recv(64)
                    if not data:
                        return
                    conn.sendall(data)
            except OSError:
                pass

    def accept():
        while True:
            conn = server.accept()[0]
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def serve_udp(address, port):
    server = listener(address, port, socket.SOCK_DGRAM)

    def echo():
        while True:
            try:
                data, source = server.recvfrom(512)
                server.sendto(data, source)
            except OSError:
                pass

    threading.Thread(target=echo, daemon=True).start()


def connect(src, dst, port, wait=WAIT):
    conn = socket.socket(family(dst), socket.SOCK_STREAM)
    conn.settimeout(wait)
    try:
        if src:
            conn.bind((src, 0))
        conn.connect((dst, port))
        if conn.recv(2) != b"ok":
            raise OSError("no greeting")
    except OSError:
        conn.close()
        raise
    return conn


def tcp(src, dst, port, wait=WAIT):
    try:
        connect(src, dst, port, wait).close()
        return True
    except OSError:
        return False


def udp(src, dst, port, count=1, wait=WAIT):
    """How many of count datagrams were echoed."""
    with socket.socket(family(dst), socket.SOCK_DGRAM) as sock:
        if src:
            sock.bind((src, 0))
        sock.connect((dst, port))
        replies = 0
        try:
            for n in range(count):
                sock.send(b"%d" % n)
            deadline = time.monotonic() + wait
            while replies < count and select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
                sock.recv(64)
                replies += 1
        except OSError:
            pass
        return replies


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ping(src, dst, wait=WAIT):
    ident = random.randrange(1, 0xFFFF)
    body = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    body = struct.pack("!BBHHH", 8, 0, checksum(body), ident, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
        sock.bind((src or "0.0.0.0", 0))
        try:
            sock.sendto(body, (dst, 0))
            deadline = time.monotonic() + wait
            while select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
                reply = sock.recv(256)[20:]
                if len(reply) >= 8 and reply[0] == 0 and struct.unpack("!H", reply[4:6])[0] == ident:
                    return True
        except OSError:
            pass
        return False


def syn(source, target, port):
    """One TCP SYN with a source of our choosing, IP header included."""
    sport = random.randrange(1024, 65535)
    head = struct.pack("!HHIIBBHHH", sport, port, random.getrandbits(32), 0, 5 << 4, 2, 64240, 0, 0)
    pseudo = socket.inet_aton(source) + socket.inet_aton(target) + struct.pack("!BBH", 0, 6, len(head))
    head = head[:16] + struct.pack("!H", checksum(pseudo + head)) + head[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, 6, 0, socket.inet_aton(source), socket.inet_aton(target))
    return ip + head


class Flood:
    """SYNs from many made-up sources, on one processor: the pressure counter of the kernel is per processor."""

    def __init__(self, target, port, pps):
        self.stop = threading.Event()
        self.sent = 0
        self.thread = threading.Thread(target=self.run, args=(target, port, pps), daemon=True)
        self.thread.start()

    def run(self, target, port, pps):
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        started = time.monotonic()
        with sock:
            while not self.stop.is_set():
                for _ in range(20):
                    source = "198.18.%d.%d" % (random.randrange(60, 64), random.randrange(1, 255))
                    sock.sendto(syn(source, target, port), (target, 0))
                    self.sent += 1
                ahead = self.sent / pps - (time.monotonic() - started)
                if ahead > 0:
                    time.sleep(ahead)


class FarEnd:
    """The requests the far end answers."""

    def __init__(self):
        self.held = None
        self.flood = None

    def hold(self, src, dst, port):
        self.held = connect(src, dst, port, 2)
        return True

    def echo_held(self):
        try:
            self.held.settimeout(WAIT)
            self.held.sendall(b"ping")
            return self.held.recv(4) == b"ping"
        except OSError:
            return False

    def flood_start(self, target, port, pps):
        self.flood = Flood(target, port, pps)
        return True

    def flood_stop(self):
        self.flood.stop.set()
        self.flood.thread.join()
        return self.flood.sent

    def many(self, calls):
        """Runs the calls at once, so that probes that wait do not add up."""
        results = [None] * len(calls)

        def run(at, call):
            results[at] = self.answer(call)

        threads = [threading.Thread(target=run, args=(at, call)) for at, call in enumerate(calls)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return results

    def answer(self, request):
        op, args = request[0], request[1:]
        if op in ("tcp", "udp", "ping"):
            return {"tcp": tcp, "udp": udp, "ping": ping}[op](*args)
        return getattr(self, op)(*args)


def far_end():
    os.sched_setaffinity(0, {0})
    for any_address in ("0.0.0.0", "::"):
        serve_tcp(any_address, 8081)
        serve_tcp(any_address, 8082)
        serve_udp(any_address, 5354)
    end = FarEnd()
    print("ready", flush=True)
    for line in sys.stdin:
        try:
            answer = {"result": end.answer(json.loads(line))}
        except Exception as error:
            answer = {"error": repr(error)}
        print(json.dumps(answer), flush=True)


class Peer:
    """The near side of the far end."""

    def __init__(self):
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", "peer", sys.executable, os.path.abspath(__file__)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        if self.proc.stdout.readline().strip() != "ready":
            raise RuntimeError("the far end did not start")

    def __call__(self, *request):
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        answer = json.loads(self.proc.stdout.readline())
        if "error" in answer:
            raise RuntimeError("far end %r: %s" % (request, answer["error"]))
        return answer["result"]


def build(host_if):
    """The pair: host_if stays here with the addresses the firewall faces, wl1 moves into the namespace "peer"."""

    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    ip("netns", "add", "peer")
    ip("link", "add", host_if, "type", "veth", "peer", "name", "wl1")
    ip("link", "set", "wl1", "netns", "peer")
    ip("addr", "add", HOST + "/24", "dev", host_if)
    ip("-6", "addr", "add", HOST6 + "/64", "dev", host_if, "nodad")
    ip("link", "set", host_if, "up")
    ip("-n", "peer", "link", "set", "lo", "up")
    ip("-n", "peer", "link", "set", "wl1", "up")
    for address in PEER.values():
        ip("-n", "peer", "addr", "add", address + "/24", "dev", "wl1")
    for address in PEER6.values():
        ip("-n", "peer", "-6", "addr", "add", address + "/64", "dev", "wl1", "nodad")
    for any_address in ("0.0.0.0", "::"):
        serve_tcp(any_address, 8080)
        serve_tcp(any_address, 9999)
        serve_udp(any_address, 5353)


if __name__ == "__main__":
    far_end()
