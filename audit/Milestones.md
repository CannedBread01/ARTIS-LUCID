# P1 · Course milestones

## M1 · Project plan and paper structure

**Research question.** Can LUCID's reported detection performance be independently reproduced, and do high-fidelity substitutes for the network reveal dependencies that matter under source shift?

**Scope.** Train the official small CNN from packet-level tensors. Treat the released 2019 example as a demonstration corpus. Treat historical ISCX2012, CIC-IDS2017 and CSE-CIC-IDS2018 as the benchmark reproduction target. Source membership must be known at test time for evaluation purposes, and must never enter the model as an input.

**Work packages.** Acquire and hash captures; inspect the parser, labels and split unit; train and validate the CNN; extract and evaluate TRUSTEE trees; test feature removal and cross-source transfer; document limitations. The group can divide these packages among members without coupling the report to an invented authorship assignment.

**Paper structure.** Research questions and prior work; provenance; manual inspection; training and methods; internal and transfer results; surrogate fidelity; ablation and labels; credibility assessment; conclusions and reproducibility.

## M2 · Literature review for 4 December

LUCID offers a packet-level case in which a detector's input can be reconstructed without adding graph or historical context. Its convolution covers consecutive packets, and a maximum over time selects the strongest filter response. In the authors' evaluation, the same composite training source supplies examples from each domain represented at test time. Their Table VI reports 0.9946 positive-class F1 on UNB201X. Table X ranks Highest Layer and IP Flags first in kernel activation. These two results motivate different questions: transfer concerns the conditions under which classifications hold, whereas feature attribution concerns how a trained predictor produces them.

Jacobs et al. propose querying a predictor with training examples and extracting a decision tree from its answers. High fidelity means the tree can approximate the detector within the evaluated sample. It says nothing by itself about the correctness of the answer. LUCID's fixed tensor can be flattened reversibly, with names preserving each packet position and field. In contrast, a graph detector's prediction can depend on the surrounding graph even when the focal flow is unchanged.

Engelen et al. and Liu et al. show how benchmark construction and labelling can affect conclusions on the CIC corpora. An error in a published flow-summary CSV may be irrelevant to a packet-derived model. A wrong time window, changed endpoint, or distinction between attempted and completed traffic can directly alter what its training labels mean. Applying the Arp et al. taxonomy therefore requires an explicit causal link between each pitfall and this implementation.

**References.** Doriguzzi-Corin et al., IEEE TNSM 2020, DOI 10.1109/TNSM.2020.2971776. Jacobs et al., ACM CCS 2022, DOI 10.1145/3548606.3560609. Arp et al., USENIX Security 2022. Engelen et al., IEEE Security and Privacy Workshops 2021. Liu et al., IEEE CNS 2022. Full source links are in README.md.

## M3 · Experiments and evaluation for 11 December

| Experiment | Comparison | Measurement | Interpretation guard |
|---|---|---|---|
| Partial replication | Same-source train/validation/test | Confusion matrix, positive F1, recall, false-positive rate | State corpus, representation and sample counts |
| Manual audit | Classes and split pairs | First-length quartiles, packet occupancy, canonical-key overlap | Cross-file key reuse is not proof of duplicate packets |
| TRUSTEE | Tree predictions versus frozen CNN | Held-out agreement, class-conditioned counts, depth and leaves | Distinguish fidelity from accuracy |
| Feature ablation | Baseline and freshly trained CNN | Held-out and external F1 after removing feature families | Correlated signals can substitute |
| Transfer | Train on one source, hold a second source out entirely | Positive recall, F1 and both error counts | Label policy and traffic change together |
| Label check | Endpoint-only and time-qualified Friday labels | Packet counts, changed fragment labels, paired retraining | Time qualification does not reproduce all corrected flow cases |
| Stability | Same train/val/test tensors, new initialisations | F1 per seed | Captures remain shared across repeats |

**Decision rule.** Report the results even when the tree is large or fidelity is weak. A small high-agreement tree supports a descriptive claim about that CNN on that sample. A large transfer loss supports a source-sensitivity claim. Neither justifies declaring the original paper invalid. Where the historical trace, labels or hardware cannot be aligned, report the result as unverified.

## M4 and M5

The 10–15 page LNCS paper, slides, saved networks and offline demonstration are the M4/M5 materials. Replace the group author placeholder before submission. No material has been submitted or emailed.
