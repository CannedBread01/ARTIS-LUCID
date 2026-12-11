# P1 · Auditing LUCID with TRUSTEE

Open Report.pdf and Slides.pdf first. Their LaTeX sources are editable. “P1 Project Group” is a placeholder for the four authors' names. The report describes a partial reproduction using real packet records. The exact three-source composite was not reconstructed.

## Demonstrate a saved experiment

From this directory, create a Python 3.12 virtual environment, install the packages in requirements.txt, and run **python demo.py B**. It scores the saved network, checks the internal and external confusion matrices against the reported values, and prints the extracted rule. This requires no packet downloads.

| Run | Train | External test | Packets / seconds |
|---|---|---|---|
| A | 2018 victim-host prefixes | 2019 repository example | 10 / 10 |
| B | 2019 repository example | 2018 victim-host prefixes | 10 / 10 |
| C | Three 2017 Friday slices inside repaired attack interval | 2018 victim-host prefixes | 100 / 100 |
| D | 2018 victim-host prefixes | Three 2017 Friday event slices | 100 / 100 |

A–D JSON files include both tree fidelities, CNN metrics, stability, selected epochs and ablations. Input manifests include SHA-256 hashes, class counts before balancing and flow-key overlaps. Manifest count tuples give total, positive, negative. Training result split counts give benign, positive.

## Train again from the included arrays

Run these commands from a separate copy to preserve the reference outputs.

    git clone https://github.com/doriguzzi/lucid-ddos upstream
    git -C upstream checkout 960ef782efae9f0535e4eef0c6d83edd311cda23
    bash run_main.sh upstream
    python repeat.py upstream
    python trust_report.py
    python derive_time17.py
    python train.py sensitivity.npz sample19.npz originalLabels upstream
    python train.py time17.npz sample19.npz intervalLabels upstream
    python tables.py

The training adapter loads the published network builder from the pinned checkout and uses a current Adam constructor. Device and floating-point differences can affect retraining. The saved weights and test tensors are authoritative for the report.

## Rebuild tensors from captures

Install TShark 4.4.19 and put it on PATH. Start in this directory with the pinned repo named upstream.

    export PYTHONPATH="$PWD/upstream"
    project="$PWD"
    mkdir -p captures/y17 captures/event17 captures/y18 captures/check18
    (cd captures/y17 && python "$project/fetch_2017.py")
    (cd captures/check18 && python "$project/fetch_2018.py")
    cp captures/y17/friday-7400000000.pcap captures/y17/friday-8000000000.pcap captures/y17/friday-8500000000.pcap captures/event17/
    cp captures/check18/victim-part*.pcap captures/y18/
    python prepare.py captures/event17 DOS2017 inside17 official 100
    python prepare.py captures/y18 DOS2018 official18long official 100
    python prepare.py captures/y18 DOS2018 sample18 official 10
    python prepare.py upstream/sample-dataset DOS2019 sample19 official 10
    python prepare.py captures/y17 DOS2017 sensitivity fields 10
    python derive_time17.py
    python label_check.py 17 captures/y17/friday-6800000000.pcap 17 captures/y17/friday-7400000000.pcap 17 captures/y17/friday-8000000000.pcap 17 captures/y17/friday-8500000000.pcap 18 captures/y18/victim-part1.pcap 18 captures/y18/victim-part2.pcap 18 captures/check18/comparison-host.pcap

The main results use the authors' PyShark parser, flow grouping, labels, balancing, splitting and normalisation. Preparation sorts input filenames and calls those functions sequentially. The auxiliary label-policy experiment uses a faster TShark field reader. Its last protocol-stack token approximates the highest layer. Both sides of the label comparison use identical features and folds. In the 2017 fetcher, check reconstructed hashes against the manifest. The 2018 fetcher reads selected members from the AWS archive. The comparison host serves only the label check.

## Original sources and remaining limits

The first public implementation at b21ad52af90606c88f37a819b96f4fff4a830485 includes the 2012 XML label path. A complete extension needs the matching Tuesday PCAP and XML, verified time alignment, the paper's original Table III selections and Section IV-B source balancing. For a full corrected-flow rerun, establish direction, time and vantage-point alignment; report unmatched, ambiguous and attempted flows before calculating F1. The documented 2018 internal targets differ. The hardware speed claim was not tested.

- LUCID: https://arxiv.org/abs/2002.04902 and https://github.com/doriguzzi/lucid-ddos
- TRUSTEE: https://sites.cs.ucsb.edu/~arpitgupta/pdfs/trustee.pdf and https://trusteeml.github.io/
- Evaluation pitfalls: https://www.usenix.org/conference/usenixsecurity22/presentation/arp
- Revised labels: https://intrusion-detection.distrinet-research.be/WTMC2021/ and https://intrusion-detection.distrinet-research.be/CNS2022/index.html
- Datasets: https://www.unb.ca/cic/datasets/ids.html and https://registry.opendata.aws/cse-cic-ids2018/
- Springer class: https://ctan.org/pkg/llncs

With standard TeX Live, run pdflatex twice on Report.tex and twice on Slides.tex. The tables and chart are included, so compiling the documents does not require retraining.
