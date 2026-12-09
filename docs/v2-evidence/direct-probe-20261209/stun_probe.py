#!/usr/bin/env python3
"""Non-invasive UDP/STUN direct-path probe.

Binds one ephemeral UDP socket, discovers its NAT mapping via a public STUN
server, then waits for a peer endpoint file and sends small probe datagrams to
the peer's mapped address. Reports whether *any* UDP packet from the peer
arrives. Does not install anything, change routes/firewall, or touch SSH.

Usage:
  stun_probe.py --server HOST:PORT --out FILE --peer-file FILE --label NAME \
                --timeout 45
"""
import argparse
import os
import socket
import struct
import sys
import time

MAGIC = 0x2112A442


def discover(server, port, timeout=4.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    s.settimeout(timeout)
    tid = os.urandom(12)
    req = struct.pack("!HHI12s", 0x0001, 0, MAGIC, tid)
    s.sendto(req, (server, port))
    data, _ = s.recvfrom(2048)
    if len(data) < 20:
        raise RuntimeError("short STUN response")
    _typ, length, cookie = struct.unpack("!HHI", data[:8])
    if cookie != MAGIC:
        raise RuntimeError("bad STUN magic")
    i = 20
    end = 20 + length
    while i + 4 <= end:
        at, alen = struct.unpack("!HH", data[i:i + 4])
        val = data[i + 4:i + 4 + alen]
        i += 4 + alen
        if at in (0x0020, 0x0001) and len(val) >= 8:
            family = val[1]
            rport = struct.unpack("!H", val[2:4])[0]
            if at == 0x0020:
                rport ^= 0x2112
            if family == 1:
                rip = struct.unpack("!I", val[4:8])[0]
                if at == 0x0020:
                    rip ^= MAGIC
                return s, socket.inet_ntoa(struct.pack("!I", rip)), rport
            if family == 2 and len(val) >= 20:
                raw = bytearray(val[4:20])
                if at == 0x0020:
                    mask = struct.pack("!I12s", MAGIC, tid)
                    for j in range(16):
                        raw[j] ^= mask[j]
                return s, socket.inet_ntop(socket.AF_INET6, bytes(raw)), rport
    raise RuntimeError("no mapped address in STUN response")


def parse_peer(path):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        return None
    host, port = text.rsplit(":", 1)
    return host, int(port)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--peer-file", required=True)
    ap.add_argument("--label", default="probe")
    ap.add_argument("--timeout", type=float, default=45.0)
    args = ap.parse_args()
    host, port = args.server.rsplit(":", 1)
    try:
        s, ip, p = discover(host, int(port))
    except Exception as e:
        print("RESULT label=%s success=false stage=stun error=%r" % (args.label, e), flush=True)
        return 1
    mapped = "%s:%d" % (ip, p)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(mapped + "\n")
    print("MAPPED label=%s endpoint=%s" % (args.label, mapped), flush=True)

    deadline = time.time() + args.timeout
    peer = None
    while time.time() < deadline:
        try:
            peer = parse_peer(args.peer_file)
        except OSError:
            peer = None
        if peer:
            break
        time.sleep(0.2)
    if not peer:
        print("RESULT label=%s success=false stage=no_peer mapped=%s" % (args.label, mapped), flush=True)
        return 2

    print("PEER label=%s peer=%s:%d" % (args.label, peer[0], peer[1]), flush=True)
    s.settimeout(0.05)
    nonce = ("%s-%d" % (args.label, os.getpid())).encode()
    got = False
    last_send = 0.0
    while time.time() < deadline:
        now = time.time()
        if now - last_send > 0.2:
            try:
                s.sendto(b"PROBE " + nonce, (peer[0], peer[1]))
            except OSError:
                pass
            last_send = now
        try:
            data, addr = s.recvfrom(2048)
            if data.startswith(b"PROBE") or data.startswith(b"ACK"):
                got = True
                print("RECEIVED label=%s from=%s:%d data=%r" % (args.label, addr[0], addr[1], data[:40]), flush=True)
                try:
                    s.sendto(b"ACK " + nonce, addr)
                except OSError:
                    pass
                break
        except (socket.timeout, ConnectionResetError, OSError):
            pass
    print("RESULT label=%s success=%s mapped=%s peer=%s:%d" %
          (args.label, "true" if got else "false", mapped, peer[0], peer[1]), flush=True)
    return 0 if got else 3


if __name__ == "__main__":
    sys.exit(main())
