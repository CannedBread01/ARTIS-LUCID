"""Shrink two limitations of the LUCID audit.

1. Small test sets -> 95% bootstrap confidence intervals for every F1 we report, and a 95% upper
   bound on recall when a model finds 0 attacks (Clopper-Pearson).
2. "TRUSTEE is not proof / could be luck" -> retrain A-D and the combined model with two more seeds
   (7, 23) and check whether TRUSTEE picks the same first split and feature families.
Writes robustness_results.json.
"""
import json, random, sys
from pathlib import Path
import numpy as np
from scipy.stats import beta
from sklearn.metrics import accuracy_score

_up = Path(__file__).resolve().parents[1]
AUDIT = _up / "audit_package" if (_up / "audit_package").exists() else _up
sys.path.insert(0, str(AUDIT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from train import fit, FEATURES  # noqa: E402
from trustee import ClassificationTrustee  # noqa: E402
import combined as C  # noqa: E402

RNG = np.random.default_rng(0)


def f1_ci(c, reps=10000):
    """Bootstrap the test set: resample (label, prediction) pairs from the confusion counts."""
    cells = np.repeat([0, 1, 2, 3], [c["tp"], c["fn"], c["fp"], c["tn"]])
    draws = RNG.choice(cells, size=(reps, len(cells)))
    tp, fn, fp = [(draws == k).sum(1) for k in (0, 1, 2)]
    f1 = np.where(2 * tp + fn + fp > 0, 2 * tp / np.maximum(2 * tp + fn + fp, 1), 0)
    out = {"f1": round(2 * c["tp"] / max(2 * c["tp"] + c["fn"] + c["fp"], 1), 3),
           "ci95": [round(float(np.percentile(f1, 2.5)), 3), round(float(np.percentile(f1, 97.5)), 3)]}
    pos = c["tp"] + c["fn"]
    if c["tp"] == 0 and pos:
        out["recall_upper95"] = round(float(beta.ppf(0.95, 1, pos)), 4)  # one-sided, 0 of pos found
    return out


def tree_summary(model, x, y):
    rows = x.reshape(len(x), -1)
    np.random.seed(1); random.seed(1)
    t = ClassificationTrustee(model)
    t.fit(rows, y, num_iter=6, num_stability_iter=3, samples_size=.40, top_k=5)
    full, pruned, _, _ = t.explain(top_k=5)
    n = x.shape[1]
    names = [f"pkt{i+1}_{f}" for i in range(n) for f in FEATURES]
    imp = full.feature_importances_.reshape(n, 11).sum(axis=0)
    return {"first_split": names[pruned.tree_.feature[0]], "leaves": int(pruned.get_n_leaves()),
            "top_families": [FEATURES[i] for i in imp.argsort()[::-1][:2] if imp[i] > 0]}, pruned


def main():
    R = {"ci": {}, "seeds": {}}
    # 1. confidence intervals from the saved results
    for run in "ABCD":
        d = json.loads((AUDIT / f"{run}.json").read_text())
        R["ci"][run] = {k: f1_ci(d[k]) for k in ["internal", "transfer", "ablated_internal", "ablated_transfer"]}
    comb = json.loads((Path(__file__).resolve().parent / "combined_results.json").read_text())
    R["ci"]["combined_seed1"] = {s: f1_ci(v) for s, v in comb["combined"][0]["per_source"].items()}
    R["ci"]["combined_seed1"]["overall"] = f1_ci(comb["combined"][0]["overall"])
    R["ci"]["leave_one_out"] = {s: f1_ci(v["unseen"]) for s, v in comb["leave_one_out"].items()}
    print(json.dumps(R["ci"], indent=0), flush=True)

    # 2. TRUSTEE across seeds
    for run in "ABCD":
        d = json.loads((AUDIT / f"{run}.json").read_text())
        data = np.load(AUDIT / Path(d["source"]).name)
        R["seeds"][run] = {"seed1_saved_tree": (AUDIT / f"{run}-tree.txt").read_text().splitlines()[0]}
        for seed in [7, 23]:
            model, _ = fit(data, C.REPO, seed)
            s, pruned = tree_summary(model, data["train"], data["train_y"])
            held = data["test"].reshape(len(data["test"]), -1)
            s["agreement"] = round(accuracy_score(model.predict(data["test"]), pruned.predict(held)), 3)
            R["seeds"][run][seed] = s
            print(run, seed, s, flush=True)
    alld = C.load()
    comb_data = C.combine(alld, list(C.SOURCES))
    for seed in [7, 23]:
        model, _ = fit(comb_data, C.REPO, seed)
        s, pruned = tree_summary(model, comb_data["train"], comb_data["train_y"])
        held = comb_data["test"].reshape(len(comb_data["test"]), -1)
        s["agreement"] = round(accuracy_score(model.predict(comb_data["test"]), pruned.predict(held)), 3)
        R["seeds"].setdefault("combined", {})[seed] = s
        print("combined", seed, s, flush=True)
    Path("robustness_results.json").write_text(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
