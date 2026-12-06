import argparse
import json
import os
import re
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor


def sys_dns():
    out = []
    try:
        r = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        for s in r.stdout.split():
            s = s.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", s) and s not in out:
                out.append(s)
    except Exception:
        pass
    return out


def enc_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def query(server, name, timeout):
    tid = os.urandom(2)
    pkt = (
        tid
        + b"\x01\x00"
        + b"\x00\x01"
        + b"\x00" * 6
        + enc_name(name)
        + b"\x00\x01\x00\x01"
    )
    t0 = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(1024)
        s.close()
    except Exception:
        return {
            "rcode": None,
            "ms": int((time.time() - t0) * 1000),
            "a": [],
            "flags": ["timeout"],
        }
    ms = int((time.time() - t0) * 1000)
    flags = []
    rcode = data[3] & 0x0F
    an = struct.unpack(">H", data[6:8])[0]
    a = []
    i = 12

    def skip(i):
        while True:
            l = data[i]
            if l == 0:
                return i + 1
            if l & 0xC0 == 0xC0:
                return i + 2
            i += l + 1

    for _ in range(struct.unpack(">H", data[4:6])[0]):
        i = skip(i) + 4
    for _ in range(an):
        i = skip(i)
        t, _c, _ttl, dl = struct.unpack(">HHIH", data[i : i + 10])
        i += 10
        if t == 1 and dl == 4:
            a.append(socket.inet_ntoa(data[i : i + 4]))
        i += dl
    for x in a:
        if x in ("0.0.0.0", "127.0.0.1"):
            flags.append("sinkhole")
        if x.startswith("100."):
            p = int(x.split(".")[1])
            if 64 <= p <= 127:
                flags.append("internal")
    return {"rcode": rcode, "ms": ms, "a": a, "flags": sorted(set(flags))}


DOM = {"baidu.com": "domestic", "bilibili.com": "domestic", "github.com": "overseas"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", nargs="+", default=list(DOM))
    ap.add_argument("--resolvers", nargs="*")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = a.resolvers or (sys_dns() + ["100.100.100.100"])
    seen = []
    [seen.append(r) for r in res if r not in seen]
    res = seen
    rows = []
    with ThreadPoolExecutor(16) as ex:
        futs = [
            (r, n, i, ex.submit(query, r, n, a.timeout))
            for i in range(a.rounds)
            for n in a.names
            for r in res
        ]
        for r, n, i, f in futs:
            d = f.result()
            rows.append(
                {"resolver": r, "domain": n, "region": DOM.get(n, "?"), "round": i, **d}
            )
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return
    print(f"{'resolver':<18}{'domain':<16}{'region':<10}{'rcode':<7}{'ms':<6}A / flags")
    for x in rows:
        print(
            f"{x['resolver']:<18}{x['domain']:<16}{x['region']:<10}{x['rcode']!s:<7}{x['ms']:<6}{','.join(x['a']) or '-'} {' '.join(x['flags'])}"
        )
    print("\n-- summary --")
    for r in res:
        rr = [x for x in rows if x["resolver"] == r]
        print(
            f"{r}: ok={sum(1 for x in rr if x['rcode'] == 0)}/{len(rr)} timeout={sum(1 for x in rr if 'timeout' in x['flags'])} internal={sum(1 for x in rr if 'internal' in x['flags'])}"
        )


main()
