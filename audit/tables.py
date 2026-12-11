"""Compile paper tables and presentation data from frozen experiment outputs."""
from pathlib import Path
import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
def read(name):
    return json.loads(Path(name+".json").read_text())
def table(headers,rows):
    align="l"+"r"*(len(headers)-1)
    body="\n".join(" & ".join(map(str,r))+r"\\" for r in rows)
    return ("\\begin{center}\\small\n\\begin{tabular}{"+align+"}\\toprule\n"+" & ".join(headers)+r"\\\midrule"+"\n"+body+"\n\\bottomrule\\end{tabular}\\end{center}\n")
def write(name,value):
    Path(name+".tex").write_text(value)
def tex(name):
    return name.replace("_",r"\_")
titles=["2018 (10)","2019 (10)","2017 (100)","2018 (100)"]
externals=["2019","2018","2018","2017"]
runs=[read(k) for k in "ABCD"]
rows=[]
for title,target,r in zip(titles,externals,runs):
    for name,destination in [("internal","same"),("transfer",target)]:
        m=r[name]
        rows.append([title,destination,m["n"],m["fp"],m["fn"],f'{m["recall"]:.3f}',f'{m["f1"]:.3f}'])
write("performance",table(["Train ($n$)","Test","Cases","FP","FN","Recall","F1"],rows))
rows=[]
for title,r in zip(titles,runs):
    t=r["tree"]["pruned"]
    rows.append([title,t["leaves"],t["depth"],f'{r["tree"]["full"]["agreement"]:.3f}',f'{t["agreement"]:.3f}',f'{t["against_labels"]["f1"]:.3f}'])
write("surrogates",table(["Train ($n$)","Leaves","Depth","Full fidelity","Pruned fidelity","Tree F1"],rows))
rows=[]
for title,r in zip(titles,runs):
    rows.append([title,", ".join(tex(k) for k in r["ablated_families"]),f'{r["internal"]["f1"]:.3f}',f'{r["ablated_internal"]["f1"]:.3f}',f'{r["ablated_transfer"]["f1"]:.3f}'])
write("ablations",table(["Source","Removed","Base F1","New F1","Transfer F1"],rows))
orig,alt=read("originalLabels"),read("intervalLabels")
d=np.load("sensitivity.npz")
flips=[int(np.sum(d[s+"_y"]!=d[s+"_time_y"])) for s in ["train","val","test"]]
write("labels",r"Of 30,060 endpoint-matching packets in the earlier slice, zero fell inside the repaired interval. All 46,898 matching packets in the three event slices fell inside it. Holding the four-slice tensors and split assignment fixed, an interval-qualified policy changed "+
      f"{flips[0]:,} training, {flips[1]:,} validation and {flips[2]:,} test labels. After retraining, within-policy test F1 changed from {orig['internal']['f1']:.3f} to {alt['internal']['f1']:.3f}. "+
      "The target changed between the two scores. Both runs used the same offline field reader. They do not separate successful and attempted flows.")
rows=[]
manual={}
for title,r in zip(titles,runs):
    xfile=r["source"]
    d=np.load(xfile)
    per={}
    for c in (0,1):
        x=d["train"][d["train_y"]==c]
        occ=(x[:,:,1]>0).sum(1)
        per[c]={"first_ip_length_quartiles":np.quantile(x[:,0,1]*65536,[.25,.5,.75]).tolist(),"occupied_rows_quartiles":np.quantile(occ,[.25,.5,.75]).tolist()}
    manual[title]={"classes":per,"key_overlap":read(xfile[:-4])["key_overlap"]}
    rows.append([title,len(d["train"]),len(d["val"]),len(d["test"]),int(per[0]["first_ip_length_quartiles"][1]),int(per[1]["first_ip_length_quartiles"][1]),manual[title]["key_overlap"]["train_test"]])
Path("manual-audit.json").write_text(json.dumps(manual,indent=2))
write("manual",table(["Source","Train","Val","Test","Benign B","DDoS B","Keys"],rows))
fig,ax=plt.subplots(figsize=(8,3.4))
x=np.arange(4)
for dx,field,color,label in [(-.18,"internal","#206a65","Same-source test"),(.18,"transfer","#b86234","Cross-source test")]:
    bars=ax.bar(x+dx,[v[field]["f1"] for v in runs],.34,color=color,label=label)
    ax.bar_label(bars,fmt="%.2f",padding=2,fontsize=9)
ax.set(xticks=x,xticklabels=["2018 → 2019\n10 packets","2019 → 2018\n10 packets","2017 → 2018\n100 packets","2018 → 2017\n100 packets"],ylim=(0,1.16),ylabel="Positive-class F1")
ax.spines[["top","right"]].set_visible(False)
ax.legend(loc="upper center",bbox_to_anchor=(.5,1.19),ncol=2,frameon=False)
fig.tight_layout()
fig.savefig("transfer.pdf",bbox_inches="tight")
