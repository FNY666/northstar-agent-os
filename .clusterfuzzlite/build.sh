#!/bin/bash -eu
# Build the Northstar run-contract fuzz target for ClusterFuzzLite.
# Only test code is added; product modules are copied read-only next to the
# fuzzer so its imports resolve inside the sandbox.
cd "$SRC/northstar-agent-os"
cp components/northstar-run-contract/contract.py "$OUT/"
cp components/northstar-run-contract/audit.py "$OUT/"
compile_python_fuzzer fuzz/fuzz_run_contract.py
# Seed corpus: ClusterFuzzLite/libFuzzer picks up <target>_seed_corpus.zip.
zip -j "$OUT/fuzz_run_contract_seed_corpus.zip" fuzz/corpus/*
