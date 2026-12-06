import argparse
import json
import os
import re
import socket
import struct
import subprocess
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TypedDict


class DnsAnswer(TypedDict):
    """单个解析器对单个域名的应答；rcode 为 None 表示查询失败、已降级为 timeout。"""

    rcode: int | None
    ms: int
    a: list[str]
    flags: list[str]


class ProbeRow(TypedDict):
    """一行探测结果：目标元信息 + 应答；键顺序即 --json 输出顺序。"""

    resolver: str
    domain: str
    region: str
    round: int
    rcode: int | None
    ms: int
    a: list[str]
    flags: list[str]


def sys_dns() -> list[str]:
    """读取本机各网卡配置的 IPv4 DNS；任何失败都静默降级为空列表。"""
    out: list[str] = []
    try:
        # 刻意不设 check：只关心 stdout，PowerShell 非零退出也按“没读到系统 DNS”处理。
        r = subprocess.run(  # noqa: PLW1510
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
    except Exception:  # noqa: S110, BLE001
        # 刻意宽捕获且不记录：取网卡 DNS 失败不应中断探测，等价于“无系统 DNS”。
        pass
    return out


def enc_name(n: str) -> bytes:
    """把域名编码为 DNS 报文的 QNAME（长度前缀 + 结尾零字节）。"""
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def query(server: str, name: str, timeout: float) -> DnsAnswer:
    """向 server 发一条 UDP A 记录查询；任何异常都降级为 flags=["timeout"] 的应答。"""
    tid: bytes = os.urandom(2)
    pkt: bytes = (
        tid
        + b"\x01\x00"
        + b"\x00\x01"
        + b"\x00" * 6
        + enc_name(name)
        + b"\x00\x01\x00\x01"
    )
    t0: float = time.time()
    data: bytes
    try:
        s: socket.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(1024)
        s.close()
    except Exception:  # noqa: BLE001
        # 宽捕获是接口约定的一部分：超时、连接被拒、报文异常都统一降级为 timeout 行。
        return DnsAnswer(
            rcode=None,
            ms=int((time.time() - t0) * 1000),
            a=[],
            flags=["timeout"],
        )
    ms: int = int((time.time() - t0) * 1000)
    flags: list[str] = []
    rcode: int = data[3] & 0x0F
    an: int = struct.unpack(">H", data[6:8])[0]
    a: list[str] = []
    i: int = 12

    def skip(i: int) -> int:
        """返回从偏移 i 开始的域名之后的偏移（支持 0xC0 压缩指针）。"""
        while True:
            l: int = data[i]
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
    return DnsAnswer(rcode=rcode, ms=ms, a=a, flags=sorted(set(flags)))


DOM: dict[str, str] = {
    "baidu.com": "domestic",
    "bilibili.com": "domestic",
    "github.com": "overseas",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", nargs="+", default=list(DOM))
    ap.add_argument("--resolvers", nargs="*")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res: list[str] = a.resolvers or (sys_dns() + ["100.100.100.100"])
    seen: list[str] = []
    [seen.append(r) for r in res if r not in seen]
    res = seen
    rows: list[ProbeRow] = []
    with ThreadPoolExecutor(16) as ex:
        futs: list[tuple[str, str, int, Future[DnsAnswer]]] = [
            (r, n, i, ex.submit(query, r, n, a.timeout))
            for i in range(a.rounds)
            for n in a.names
            for r in res
        ]
        for r, n, i, f in futs:
            d: DnsAnswer = f.result()
            rows.append(
                ProbeRow(
                    resolver=r,
                    domain=n,
                    region=DOM.get(n, "?"),
                    round=i,
                    rcode=d["rcode"],
                    ms=d["ms"],
                    a=d["a"],
                    flags=d["flags"],
                )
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
