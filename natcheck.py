#!/usr/bin/env python3
"""natcheck - is this network's NAT symmetric for UDP / TCP?

Sends STUN requests from ONE local port to several servers and compares the
public endpoint each server sees. If it changes, the NAT is symmetric.
Same servers, checks and output as natcheck.c. Python 3.8+, no extra packages.

Usage: python3 natcheck.py [UDP] [TCP]      (default: both)
"""
import errno
import os
import socket
import struct
import sys
import time

MAGIC = 0x2112A442
HEADER = 20
UDP_TRIES = 3
UDP_TIMEOUT = 1.5
TCP_TIMEOUT = 4.0
MAX_REPLY = 2048

UDP_SERVERS = [
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.nextcloud.com", 443),
    ("stunserver2025.stunprotocol.org", 3478),
]
TCP_SERVERS = [
    ("stun.nextcloud.com", 443),
    ("stunserver2025.stunprotocol.org", 3478),
    ("stun.voip.blackberry.com", 3478),
    ("fwa.lifesizecloud.com", 3478),
]


class BadReply(OSError):
    def __init__(self):
        super().__init__("not a valid STUN reply")


def say(text):
    print(text, flush=True)                       # show each result as it arrives


def timed_out():
    return TimeoutError(errno.ETIMEDOUT, os.strerror(errno.ETIMEDOUT))


def arm(sock, deadline):
    """Limit the next socket call to whatever is left before the deadline."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise timed_out()
    sock.settimeout(left)


# ---------- STUN ----------

def make_request():
    tid = os.urandom(12)
    return struct.pack("!HHI", 0x0001, 0, MAGIC) + tid, tid


def parse_reply(data, tid):
    """Return (ip, port) from a Binding Success Response, or None."""
    if len(data) < HEADER or data[:2] != b"\x01\x01" or data[8:20] != tid:
        return None
    pos, plain = HEADER, None
    while pos + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, pos)
        value = data[pos + 4:pos + 4 + size]
        if len(value) < size:
            break
        if kind in (0x0020, 0x0001) and size >= 8 and value[1] == 0x01:
            port, ip = struct.unpack_from("!HI", value, 2)
            if kind == 0x0020:                    # XOR-MAPPED-ADDRESS: preferred
                return socket.inet_ntoa(struct.pack("!I", ip ^ MAGIC)), port ^ (MAGIC >> 16)
            plain = socket.inet_ntoa(struct.pack("!I", ip)), port
        pos += 4 + ((size + 3) & ~3)
    return plain


def ask_udp(sock, addr):
    request, tid = make_request()
    for _ in range(UDP_TRIES):
        sock.sendto(request, addr)
        deadline = time.monotonic() + UDP_TIMEOUT
        while True:
            try:
                arm(sock, deadline)
                data, src = sock.recvfrom(MAX_REPLY)
            except ConnectionError:               # Windows reports ICMP "port unreachable" here
                continue
            except (socket.timeout, TimeoutError):
                break
            if src == addr:
                endpoint = parse_reply(data, tid)
                if endpoint:
                    return endpoint
    raise timed_out()


def ask_tcp(sock, addr):
    request, tid = make_request()
    deadline = time.monotonic() + TCP_TIMEOUT
    data, need = b"", HEADER
    try:
        arm(sock, deadline)
        sock.connect(addr)
        sock.sendall(request)
        while len(data) < need:
            arm(sock, deadline)
            chunk = sock.recv(need - len(data))
            if not chunk:
                raise ConnectionResetError(errno.ECONNRESET, os.strerror(errno.ECONNRESET))
            data += chunk
            if len(data) == HEADER:               # header done: now the body length is known
                need = HEADER + struct.unpack_from("!H", data, 2)[0]
                if need > MAX_REPLY:
                    raise BadReply()
    except socket.timeout:
        raise timed_out() from None
    endpoint = parse_reply(data, tid)
    if not endpoint:
        raise BadReply()
    return endpoint


# ---------- the check ----------

def open_socket(kind, port=0):
    sock = socket.socket(socket.AF_INET, kind)
    try:
        if kind == socket.SOCK_STREAM:            # several connections share one local port
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):   # absent on Windows, where SO_REUSEADDR is enough
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("0.0.0.0", port))
    except OSError:
        sock.close()
        raise
    return sock


def check(name, kind, servers):
    try:
        base = open_socket(kind)                  # reserves the port; UDP also sends from it
    except OSError as e:
        say(f"\n{name}  cannot open socket: {e.strerror or e}")
        return
    port = base.getsockname()[1]
    socks, seen = [base], {}                      # seen: server IP -> public endpoint
    say(f"\n{name}  (local port {port})")

    for host, server_port in servers:
        label = f"{host}:{server_port}"
        try:
            addr = (socket.gethostbyname(host), server_port)
            if addr[0] in seen:                   # same IP twice would prove nothing
                say(f"  {label:<40} skipped (same IP as an earlier server)")
                continue
            if kind == socket.SOCK_DGRAM:
                endpoint = ask_udp(base, addr)
            else:
                sock = open_socket(kind, port)
                socks.append(sock)                # keep open: the NAT mapping stays alive
                endpoint = ask_tcp(sock, addr)
        except OSError as e:
            say(f"  {label:<40} failed ({e.strerror or e})")
            continue
        seen[addr[0]] = endpoint
        say(f"  {label:<40} sees {endpoint[0]}:{endpoint[1]}")

    for sock in socks:
        sock.close()

    endpoints = set(seen.values())
    if len(seen) < 2:
        say("  => INCONCLUSIVE: need replies from at least 2 servers")
    elif len(endpoints) > 1:
        say("  => SYMMETRIC: public endpoint changes with the destination")
    elif endpoints.pop()[1] == port:
        say("  => NOT SYMMETRIC in this run, but the port was preserved:\n"
            "     could still be a port-preserving symmetric NAT")
    else:
        say("  => NOT SYMMETRIC (cone): same public endpoint for every destination")


def main(argv):
    wanted = {a.upper() for a in argv[1:]} or {"UDP", "TCP"}
    if wanted - {"UDP", "TCP"}:
        print(f"usage: {argv[0]} [UDP] [TCP]", file=sys.stderr)
        return 2
    if "UDP" in wanted:
        check("UDP", socket.SOCK_DGRAM, UDP_SERVERS)
    if "TCP" in wanted:
        check("TCP", socket.SOCK_STREAM, TCP_SERVERS)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
