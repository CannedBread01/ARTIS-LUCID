"""Swap only labels; preserve all tensors and the train/validation/test assignment."""
import numpy as np
with np.load("sensitivity.npz") as d:
    arrays=dict(d)
for split in ("train","val","test"):
    arrays[split+"_y"]=arrays[split+"_time_y"]
np.savez_compressed("time17.npz",**arrays)
