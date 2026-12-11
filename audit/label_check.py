"""Packet-level consistency check against the DDoS intervals of Liu et al."""
import subprocess,sys,json
from pathlib import Path
from lucid_dataset_parser import IDS2018_DDOS_FLOWS
def counts(path,year):
    if year==17:
        early,late=1499453791.796937,1499454972.216560
        hosts="ip.addr==172.16.0.1 && ip.addr==192.168.10.50"
        corrected=hosts
    else:
        early,late=1519236668,1519239955
        attackers="("+" || ".join("ip.addr=="+ip for ip in IDS2018_DDOS_FLOWS["attackers"])+")"
        hosts=attackers+" && (ip.addr==172.31.69.28 || ip.addr==18.218.83.150)"
        corrected=attackers+" && ip.addr==172.31.69.25 && tcp"
    def count(rule):
        out=subprocess.check_output(["tshark","-nr",str(path),"-Y",rule,"-T","fields","-e","frame.number"])
        return len(out.splitlines())
    window=f"frame.time_epoch>={early} && frame.time_epoch<={late}"
    return dict(file=path.name,endpoint=count(hosts),endpoint_in_time=count(hosts+" && "+window),alternative_in_time=count(corrected+" && "+window))
if __name__=="__main__":
    files=[(Path(path),int(year)) for year,path in zip(sys.argv[1::2],sys.argv[2::2])]
    print(json.dumps([counts(p,y) for p,y in files],indent=2))
