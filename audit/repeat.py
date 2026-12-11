"""Random-initialisation sensitivity with identical acquisition, folds and hyperparameters."""
import json,sys
from pathlib import Path
import numpy as np
from train import fit,scores
results={}
for name in "ABCD":
    reference=json.loads(Path(name+".json").read_text())
    data=np.load(reference["source"])
    target=np.load(reference["external"])
    results[name]=[]
    for seed in (7,23):
        model,epoch=fit(data,sys.argv[1],seed)
        results[name].append({"seed":seed,"epoch":epoch,"internal":scores(data["test_y"],model.predict(data["test"])),"external":scores(target["test_y"],model.predict(target["test"]))})
Path("repeated-seeds.json").write_text(json.dumps(results,indent=2))
