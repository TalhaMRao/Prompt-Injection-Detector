#!/usr/bin/env bash
# Rebuild everything from the public data: dataset, small model, and every result in the README except the
# transformer comparison. Takes about 15 minutes on a laptop.
set -euo pipefail
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1  # one thread, so every run gives the same model
cd "$(dirname "$0")/.."

python -m training.get_data
python -m training.build_dataset

echo "== Step 1: public data only"
python -m training.train_linear --without matched_pairs
python -m evaluation.benchmark --only full --out results/benchmark_step1.json

echo "== Step 2: add matched pairs"
python -m training.train_linear
python -m evaluation.benchmark --only full --out results/benchmark_step2.json
python -m evaluation.evasion --out results/evasion_before.json

echo "== Step 3: attack the step 2 model, and train on what got through"
python -m training.harden
python -m training.train_linear --hardened --strength 10 --window 600 900 1200
python -m evaluation.benchmark
python -m evaluation.evasion
python -m evaluation.agent_replay
