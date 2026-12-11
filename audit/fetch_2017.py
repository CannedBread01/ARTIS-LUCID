"""Recover full pcapng records from deterministic ranges of the Friday PCAP."""
import struct, urllib.request
from pathlib import Path
URL="https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve/main/pcap/Friday-WorkingHours.pcap"
def fetch(spec):
    req=urllib.request.Request(URL+"?p1slice="+spec,headers={"Range":"bytes="+spec})
    with urllib.request.urlopen(req,timeout=120) as response:
        if response.status!=206: raise ValueError("Range request failed")
        return response.read()
def recover(blob,header):
    pos=0
    while True:
        pos=blob.index(b"\x06\x00\x00\x00",pos)
        length=struct.unpack_from("<I",blob,pos+4)[0]
        if 32<=length<=262200 and blob[pos+length-4:pos+length]==blob[pos+4:pos+8]: break
        pos+=1
    end=pos
    while end+12<=len(blob):
        typ,size=struct.unpack_from("<II",blob,end)
        if size<12 or size%4 or end+size>len(blob):break
        if struct.unpack_from("<I",blob,end+size-4)[0]!=size:raise ValueError("bad block")
        end+=size
    assert header[:4]==bytes.fromhex("0a0d0d0a") and header[92:96]==b"\x06\0\0\0"
    return header[:92]+blob[pos:end]
def main():
    header=fetch("0-1023")
    for offset in [6800000000,7400000000,8000000000,8500000000]:
        spec=f"{offset}-{offset+16777215}"
        Path(f"friday-{offset}.pcap").write_bytes(recover(fetch(spec),header))
if __name__=="__main__": main()
