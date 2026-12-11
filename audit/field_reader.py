"""Offline TShark field reader for large traces. Downstream flow functions are upstream."""
import hashlib, subprocess
from collections import OrderedDict
from functools import lru_cache
import lucid_dataset_parser as p

FIELDS = "frame.time_epoch frame.protocols ip.src ip.dst ip.proto ip.len ip.flags tcp.srcport tcp.dstport tcp.len tcp.ack tcp.flags tcp.window_size_value udp.srcport udp.dstport udp.length icmp.type".split()
@lru_cache(None)
def layers(value):
    stack=value.split(":")
    highest=stack[-1].upper()
    return int(hashlib.sha256(highest.encode()).hexdigest(),16)%100000000, sum(1<<i for i,v in enumerate(sorted(p.protocols)) if v in stack)

def read(path, dataset, labels, n, rows, max_flows, traffic_type, window):
    cmd=["tshark","-n","-r",str(path),"-T","fields","-E","occurrence=f"]
    for field in FIELDS:
        cmd.extend(["-e",field])
    flows=OrderedDict()
    start=None
    with subprocess.Popen(cmd,stdout=subprocess.PIPE,text=True) as proc:
        for line in proc.stdout:
            ts,stack,src,dst,proto,length,flags,sp,dp,tlen,ack,tf,win,us,ud,ulen,icmp=line.rstrip("\n").split("\t")
            ts=float(ts)
            if start is None or ts>start+window: start=ts
            if not src or not dst or not length or not proto: continue
            highest,mask=layers(stack)
            pkt=p.packet_features()
            pkt.id_fwd=(src,int(sp or us or 0),dst,int(dp or ud or 0),int(proto))
            pkt.id_bwd=(dst,pkt.id_fwd[3],src,pkt.id_fwd[1],int(proto))
            pkt.features_list=[ts,int(length),highest,int(flags or "0",16),mask,int(tlen or 0),int(ack or 0),int(tf or "0",16),int(win or 0),int(ulen or 0),int(icmp or 0)]
            p.store_packet(pkt,flows,start,n)
        if proc.wait(): raise RuntimeError("TShark extraction failed")
    p.apply_labels(flows,rows,labels,traffic_type)
