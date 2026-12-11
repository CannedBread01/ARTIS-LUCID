"""Generate TRUSTEE's native text report on the frozen 2019 expert."""
from pathlib import Path
import random
import numpy as np
import tensorflow as tf
from trustee.report.trust import TrustReport
from train import Expert, FEATURES
rng=1
np.random.seed(rng)
random.seed(rng)
data=np.load("sample19.npz")
shape=data["train"].shape[1:]
expert=Expert(tf.keras.models.load_model("B.keras",compile=False),shape)
def flat(name):
    x=data[name]
    return x.reshape(len(x),-1)
report=TrustReport(expert,X_train=flat("train"),X_test=flat("test"),y_train=data["train_y"],y_test=data["test_y"],skip_retrain=True,num_pruning_iter=1,max_iter=1,trustee_num_iter=6,trustee_num_stability_iter=3,trustee_sample_size=.4,top_k=5,feature_names=[f"pkt{i+1}_{s}" for i in range(shape[0]) for s in FEATURES],class_names=["benign","DDoS"])
Path("TRUSTEE-report.txt").write_text(str(report))
