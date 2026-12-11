#!/usr/bin/env bash
set -eu
repo=${1:-../upstream}
export TF_NUM_INTEROP_THREADS=1 TF_NUM_INTRAOP_THREADS=2 OPENBLAS_NUM_THREADS=1
python train.py sample18.npz sample19.npz A "$repo"
python train.py sample19.npz sample18.npz B "$repo"
python train.py inside17.npz official18long.npz C "$repo"
python train.py official18long.npz inside17.npz D "$repo"
