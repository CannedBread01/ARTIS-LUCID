"""Kargl's concern: does training LUCID on a COMBINATION of datasets (as the paper does) leave artifacts?

Uses the 10-packet / 10-second tensors already prepared by the audit package:
  2017 = time17.npz  (CIC-IDS2017 Friday, labels limited to the repaired attack interval)
  2018 = sample18.npz (CSE-CIC-IDS2018 victim-host captures)
  2019 = sample19.npz (CIC-DDoS2019 example captures from the LUCID repo)
Training reuses the audit's train.fit (same architecture, optimiser, early stopping) and the
pinned upstream network builder in ./upstream.

Experiments
  1. Class mix per source (is "attack" confounded with "which dataset"?)
  2. Train on the combined set (paper-like), report F1 per source and overall, 3 seeds
  3. TRUSTEE on the combined model: agreement, size, features
  4. Source fingerprint: can a small tree tell which dataset a fragment came from,
     overall and within one class? Does the combined model's tree split by source?
  5. Leave-one-source-out: train on two sources, test on the unseen third
"""
import json, random, sys
from pathlib import Path
import numpy as np
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.metrics import accuracy_score, f1_score

_up = Path(__file__).resolve().parents[1]
AUDIT = _up / "audit_package" if (_up / "audit_package").exists() else _up  # local layout vs repo layout
sys.path.insert(0, str(AUDIT))
from train import fit, scores, FEATURES  # noqa: E402
from trustee import ClassificationTrustee  # noqa: E402

_here = Path(__file__).resolve().parent
# use ./upstream if present, else the repo root (which holds the pinned lucid_cnn.py)
REPO = str(_here / "upstream" if (_here / "upstream" / "lucid_cnn.py").exists() else _here.parents[1])
SOURCES = {"2017": ("time17.npz", "_time_y"), "2018": ("sample18.npz", "_y"), "2019": ("sample19.npz", "_y")}
NAMES = [f"pkt{i+1}_{f}" for i in range(10) for f in FEATURES]


def load():
    out = {}
    for s, (f, suffix) in SOURCES.items():
        d = np.load(AUDIT / f)
        out[s] = {split: (d[split].astype(np.float32), d[split + suffix].astype(int)) for split in ["train", "val", "test"]}
    return out


def combine(data, sources):
    res = {}
    for split in ["train", "val", "test"]:
        xs = [data[s][split][0] for s in sources]
        ys = [data[s][split][1] for s in sources]
        src = [np.full(len(y), i) for i, y in zip([list(SOURCES).index(s) for s in sources], ys)]
        res[split], res[split + "_y"], res[split + "_src"] = np.concatenate(xs), np.concatenate(ys), np.concatenate(src)
    return res


def per_source(model, data, sources):
    return {s: scores(data[s]["test"][1], model.predict(data[s]["test"][0])) for s in sources}


def small(d):
    return {k: (round(v, 3) if isinstance(v, float) else v) for k, v in d.items()}


def main():
    data = load()
    allsrc = list(SOURCES)
    R = {}

    # 1. class mix per source
    R["class_mix"] = {s: {split: {"n": int(len(data[s][split][1])), "attack_share": round(float(data[s][split][1].mean()), 3)}
                          for split in ["train", "test"]} for s in allsrc}

    # 2. combined training, 3 seeds
    comb = combine(data, allsrc)
    R["combined"] = []
    models = {}
    for seed in [1, 7, 23]:
        model, epoch = fit(comb, REPO, seed)
        models[seed] = model
        pred = model.predict(comb["test"])
        R["combined"].append({"seed": seed, "epoch": epoch, "overall": small(scores(comb["test_y"], pred)),
                              "per_source": {s: small(v) for s, v in per_source(model, data, allsrc).items()}})
        print("combined seed", seed, R["combined"][-1]["overall"]["f1"], {s: v["f1"] for s, v in R["combined"][-1]["per_source"].items()}, flush=True)

    # 3. TRUSTEE on the seed-1 combined model (same settings as the audit)
    model = models[1]
    rows = comb["train"].reshape(len(comb["train"]), -1)
    held = comb["test"].reshape(len(comb["test"]), -1)
    cnn_test = model.predict(comb["test"])
    np.random.seed(1); random.seed(1)
    audit = ClassificationTrustee(model)
    audit.fit(rows, comb["train_y"], num_iter=6, num_stability_iter=3, samples_size=.40, top_k=5)
    full, pruned, agreement, reward = audit.explain(top_k=5)
    pruned.tree_.feature[pruned.tree_.children_left == -1] = -2
    tree_txt = export_text(pruned, feature_names=NAMES, decimals=7)
    Path("combined-tree.txt").write_text(tree_txt)
    imp = full.feature_importances_.reshape(10, 11).sum(axis=0)
    R["trustee_combined"] = {
        "agreement_pruned": round(accuracy_score(cnn_test, pruned.predict(held)), 3),
        "agreement_full": round(accuracy_score(cnn_test, full.predict(held)), 3),
        "leaves_pruned": int(pruned.get_n_leaves()), "depth_pruned": int(pruned.get_depth()),
        "leaves_full": int(full.get_n_leaves()),
        "feature_family_importance": {FEATURES[i]: round(float(imp[i]), 3) for i in imp.argsort()[::-1] if imp[i] > 0},
    }
    # which source ends up in which leaf of the pruned tree (test set)
    leaves = pruned.apply(held)
    leaf_mix = {}
    for leaf in np.unique(leaves):
        m = leaves == leaf
        leaf_mix[int(leaf)] = {"n": int(m.sum()), "predicts": int(pruned.predict(held[m][:1])[0]),
                               "sources": {s: int((comb["test_src"][m] == i).sum()) for i, s in enumerate(allsrc)}}
    R["trustee_combined"]["test_leaf_source_mix"] = leaf_mix
    print("trustee", R["trustee_combined"]["agreement_pruned"], R["trustee_combined"]["leaves_pruned"], flush=True)

    # 4. source fingerprint: depth-3 tree predicting the dataset of origin
    def src_tree(mask_train, mask_test):
        t = DecisionTreeClassifier(max_depth=3, random_state=0).fit(rows[mask_train], comb["train_src"][mask_train])
        return round(accuracy_score(comb["test_src"][mask_test], t.predict(held[mask_test])), 3), t
    acc_all, t_all = src_tree(np.ones(len(rows), bool), np.ones(len(held), bool))
    acc_benign, _ = src_tree(comb["train_y"] == 0, comb["test_y"] == 0)
    acc_attack, _ = src_tree(comb["train_y"] == 1, comb["test_y"] == 1)
    majority = round(float(np.bincount(comb["test_src"]).max() / len(comb["test_src"])), 3)
    R["source_fingerprint"] = {"depth3_tree_accuracy_all": acc_all, "benign_only": acc_benign, "attack_only": acc_attack,
                               "majority_baseline": majority,
                               "top_splits": export_text(t_all, feature_names=NAMES, decimals=4).splitlines()[:6]}
    print("source fingerprint", R["source_fingerprint"], flush=True)

    # 5. leave one source out
    R["leave_one_out"] = {}
    for held_out in allsrc:
        train_src = [s for s in allsrc if s != held_out]
        m, epoch = fit(combine(data, train_src), REPO, 1)
        R["leave_one_out"][held_out] = {"trained_on": train_src,
                                        "seen_sources": {s: small(v) for s, v in per_source(m, data, train_src).items()},
                                        "unseen": small(scores(data[held_out]["test"][1], m.predict(data[held_out]["test"][0])))}
        print("LOSO", held_out, R["leave_one_out"][held_out]["unseen"]["f1"], flush=True)

    Path("combined_results.json").write_text(json.dumps(R, indent=1))
    print(tree_txt)


if __name__ == "__main__":
    main()
