import json,sys
from pathlib import Path
import numpy as np
import tensorflow as tf
from train import Expert,scores

def main(key):
    if key not in ("A","B","C","D"): raise ValueError("Choose A, B, C or D")
    record=json.loads(Path(key+".json").read_text())
    model=tf.keras.models.load_model(key+".keras",compile=False)
    for run,dataset in [("internal","source"),("transfer","external")]:
        with np.load(record[dataset]) as data:
            x=data["test"]
            expert=Expert(model,x.shape[1:])
            pred=expert.predict(x.reshape(len(x),-1))
            metrics=scores(data["test_y"],pred)
            assert metrics==record[run],(metrics,record[run])
            print(run,json.dumps(metrics,indent=2))
    print(Path(key+"-tree.txt").read_text())
if __name__=="__main__": main(sys.argv[1] if len(sys.argv)>1 else "B")
