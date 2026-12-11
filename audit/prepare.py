"""Use public LUCID functions directly, avoiding the CLI multiprocessing server."""
from pathlib import Path
import sys, json, hashlib, random
import numpy as np
import lucid_dataset_parser as p

def run(folder, dataset, output, reader="official", size="10"):
    from field_reader import read
    parse = p.process_pcap if reader == "official" else read
    n = int(size)
    random.seed(1)
    flows = []
    manifest = []
    eligible = {}
    for path in sorted(Path(folder).glob("*.pcap")):
        rows = []
        parse(str(path), dataset, p.parse_labels(dataset), n, rows, 0, "all", n)
        flows.extend(rows)
        for key,flow in rows:
            eligible[id(flow)] = path.name != "friday-6800000000.pcap"
        manifest.append(dict(file=path.name, sha256=hashlib.sha256(path.read_bytes()).hexdigest(), counts=p.count_flows(rows)))
    if not flows: raise ValueError("No flow records")
    flows, _, _ = p.balance_dataset(flows)
    train, test = p.train_test_split(flows)
    train, val = p.train_test_split(train)
    arrays = {}
    keys = []
    for split, records in zip(("train","val","test"), (train,val,test)):
        x,y,k = p.dataset_to_list_of_fragments(records)
        arrays[split] = np.asarray(p.normalize_and_padding(x,*p.static_min_max(n),n),dtype="float32")
        arrays[split+"_y"] = np.array(y)
        if dataset=="DOS2017":
            arrays[split+"_time_y"] = np.array([flow["label"]*int(eligible[id(flow)]) for key,flow in records for fragment in flow if fragment != "label"])
        keys.append({min(t,(t[2],t[3],t[0],t[1],t[4])) for t in k})
    overlaps = {name:len(keys[i]&keys[j]) for i,j,name in [(0,1,"train_val"),(0,2,"train_test"),(1,2,"val_test")]}
    np.savez_compressed(output+".npz",**arrays)
    Path(output+".json").write_text(json.dumps(dict(manifest=manifest,key_overlap=overlaps),indent=2))

if __name__=="__main__":
    run(*sys.argv[1:])
