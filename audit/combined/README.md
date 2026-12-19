# Combined-dataset experiment (Kargl's main concern)

Question: LUCID's headline numbers come from training on a *combination* of datasets. Does that
combination leave artifacts, i.e. does the model learn "which dataset is this" instead of "is this DDoS"?

Run from this folder (Python 3.12, `pip install -r ../requirements.txt`): `python combined.py`
(about 10 minutes on a laptop CPU). It reuses `../train.py` (same model, optimiser, early stopping as
the audit) and the 10-packet arrays `../time17.npz`, `../sample18.npz`, `../sample19.npz`.

Outputs: `combined_results.json` (all numbers) and `combined-tree.txt` (TRUSTEE's pruned tree).

## Results (19.12.2026)

| | 2017 | 2018 | 2019 |
|---|---|---|---|
| Trained on all three (F1, seeds 1/7/23) | 0.985-0.992 | 0.997 | 0.998 |
| Trained on the other two, tested on this one (F1) | 0.265 | 0.000 | 0.000 |

- Overall F1 of the combined model: 0.995-0.996, like the paper's 0.9946 on UNB201X.
- A depth-3 tree tells the source of an attack sample with 100% accuracy, of a benign sample with 90.6%.
- Attack share differs by source: 13-16% (2017) vs 49-59% (2018, 2019).
- TRUSTEE on the combined model: 9 leaves, depth 4, agreement 98.6%; main features TCP window, IP length,
  time. Leaves mostly hold one source (e.g. one attack leaf: 121 of 122 test samples from 2019).

## Robustness checks (`robustness.py`, output `robustness_results.json`)

- 95% bootstrap confidence intervals for every F1: own-dataset lower bounds >= 0.958 (A-D) and >= 0.968
  (combined, per source). Where 0 attacks were found on another dataset, the 95% upper bound on the
  detection rate is 1.2-4.9%.
- TRUSTEE across seeds 1/7/23: for A, B, C, D and the combined model the first split is always the same
  field of the same packet (pkt3_tcp_window, pkt4_time, pkt1_highest_layer, pkt8_tcp_window, pkt2_tcp_window),
  agreement 96.5-100%.

Takeaway: the high combined score comes from learning each source's own patterns; it does not transfer
to a source left out of training. Limit: our mix uses CIC-DDoS2019 instead of ISCX2012 (not obtainable).
