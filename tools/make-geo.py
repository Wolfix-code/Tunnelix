#!/usr/bin/env python3
"""
Builds shared/geo-country.bin.gz – the offline IP → country database used for server flags (v1.5.3, replaces the
plain-HTTP ip-api.com lookups). Source: DB-IP "IP to Country Lite" (CC BY 4.0, https://db-ip.com), via the
ip-location-db mirror. Run monthly-ish:  python3 tools/make-geo.py

Format (all big-endian, whole file gzip-compressed):
  "TXG1"  u32 yyyymmdd  u16 nCountries  nCountries × 2 ASCII bytes ("--" = unknown)
  u32 n4  n4 × (varint delta of the IPv4 range start, u8 country index)
  u32 n6  n6 × (varint delta of the upper 64 bits of the IPv6 range start, u8 country index)
Each entry starts a range that lasts until the next entry; gaps are stored as "--".
"""
import gzip, io, ipaddress, os, struct, sys, time, urllib.request

BASE = "https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "shared", "geo-country.bin.gz")

def fetch(name):
    local = os.environ.get("GEO_SRC")
    if local: return open(os.path.join(local, name), encoding="ascii").read()
    with urllib.request.urlopen(BASE + name, timeout=120) as r: return r.read().decode("ascii")

def ranges(text, v6):
    rows = []
    for line in text.splitlines():
        if not line.strip(): continue
        a, b, c = line.strip().split(",")[:3]
        s, e = int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
        if v6: s >>= 64; e >>= 64
        rows.append((s, e, c.upper()))
    rows.sort()
    out, nxt = [], 0
    for s, e, c in rows:
        if s > nxt: out.append((nxt, "--"))
        s = max(s, nxt)
        if e < s: continue
        if not (out and out[-1][1] == c): out.append((s, c))
        nxt = e + 1
    if nxt < (1 << (64 if v6 else 32)): out.append((nxt, "--"))
    return out

def varint(n):
    b = bytearray()
    while True:
        x, n = n & 0x7F, n >> 7
        b.append(x | 0x80 if n else x)
        if not n: return bytes(b)

def main():
    v4 = ranges(fetch("dbip-country-ipv4.csv"), False)
    v6 = ranges(fetch("dbip-country-ipv6.csv"), True)
    ccs = sorted({c for _, c in v4 + v6} | {"--"})
    assert len(ccs) < 256
    idx = {c: i for i, c in enumerate(ccs)}
    buf = io.BytesIO()
    buf.write(b"TXG1"); buf.write(struct.pack(">IH", int(time.strftime("%Y%m%d")), len(ccs)))
    for c in ccs: buf.write(c.encode("ascii"))
    for lst in (v4, v6):
        buf.write(struct.pack(">I", len(lst))); p = 0
        for s, c in lst: buf.write(varint(s - p)); buf.write(bytes([idx[c]])); p = s
    data = gzip.compress(buf.getvalue(), 9, mtime=0)
    open(OUT, "wb").write(data)
    print(f"{OUT}: {len(v4)} IPv4 + {len(v6)} IPv6 ranges, {len(ccs)} countries, {len(data):,} bytes")

if __name__ == "__main__": main()
