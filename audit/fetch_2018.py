"""Recover complete packet records from prefixes of two original victim-host captures."""
import struct
import urllib.request
import zlib
from pathlib import Path

URL = "https://cse-cic-ids2018.s3.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/Wednesday-21-02-2018/pcap.zip"

def fetch(spec):
    req = urllib.request.Request(URL + "?partNumberProbe=" + spec.replace("-", "_"), headers={"Range": "bytes=" + spec})
    with urllib.request.urlopen(req, timeout=90) as response:
        if response.status != 206 or (not spec.startswith("-") and not response.headers["Content-Range"].startswith("bytes "+spec+"/")):
            raise ValueError("Unexpected range response")
        return response.read()

def main():
    directory = fetch("-65536")
    for part in (1, 2, 0):
        name = f"pcap/UCAP172.31.69.28 part {part}".encode() if part else b"pcap/UCAP172.31.69.25"
        pos = directory.index(name) - 46
        entry = struct.unpack_from("<4s6H3I5H2I", directory, pos)
        assert entry[0] == b"PK\x01\x02"
        offset = entry[-1]
        extra = directory[pos+46+len(name):pos+46+len(name)+entry[11]]
        if offset == 0xffffffff:
            i = 0
            while i < len(extra):
                tag, size = struct.unpack_from("<HH",extra,i)
                if tag == 1:
                    q = i+4+8*(int(entry[9]==0xffffffff)+int(entry[8]==0xffffffff))
                    offset = struct.unpack_from("<Q", extra, q)[0]
                    break
                i += size+4
        amount = 4194304 if part else entry[8]+1024
        blob = fetch(f"{offset}-{offset+amount-1}")
        assert blob[:4] == b"PK\x03\x04"
        namesize, extrasize = struct.unpack_from("<HH",blob,26)
        raw = zlib.decompressobj(-15).decompress(blob[30+namesize+extrasize:],128*1024*1024)
        assert raw[:4] in (bytes.fromhex("d4c3b2a1"),bytes.fromhex("4d3cb2a1")),raw[:24]
        end = 24
        while end+16 <= len(raw):
            size = struct.unpack_from("<I",raw,end+8)[0]
            if end+16+size > len(raw): break
            end += 16+size
        Path(f"victim-part{part}.pcap" if part else "comparison-host.pcap").write_bytes(raw[:end])

if __name__ == "__main__":
    main()
