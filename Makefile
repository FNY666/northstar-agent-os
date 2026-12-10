.PHONY: help demo test ts-test install bench install-smoke security-test security-lab code-security-lab radar-check

help:
	@echo "northstar-agent-os targets:"
	@echo "  make demo    offline product-path demo: bin/northstar agent (no API key)"
	@echo "  make test    run every component's test suite + repository doc tests"
	@echo "  make ts-test run the runtime's TypeScript face suite (needs node >= 22.6;"
	@echo "               without it the suite is skipped, not failed - the python drift"
	@echo "               gate in tests/test_typescript_sdk.py covers the same contract)"
	@echo "  make install install every component into a virtualenv (python3 -m venv .venv)"
	@echo "  make bench   public governance benchmark (denial / injection / budget / redteam)"
	@echo "  make install-smoke  clean-venv wheel install + northstar --version + bench"
	@echo "  make security-test  host evidence and native adapter contract regression"
	@echo "  make security-lab   fixed local paired evidence attack-defense lab"
	@echo "  make code-security-lab  local coding attacks + paired benign controls (fixture-only)"
	@echo "  make radar-check  validate + re-render the ecosystem radar inventory"
	@echo "  bin/northstar-kernel  process-table/scheduler/supervisor (see components/northstar-kernel)"
	@echo ""
	@echo "product entry (checkout, no pip):"
	@echo "  bin/northstar --version"
	@echo "  bin/northstar agent --workspace . --prompt 'hi' --provider scripted --scripted-text ok"
	@echo "  bin/northstar doctor --workspace ."
	@echo ""
	@echo "per-component test suites (py3.10+, no PYTHONPATH needed - the test"
	@echo "modules bootstrap their sibling-component paths themselves):"
	@echo "  cd components/northstar-agent-runtime   && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-run-evidence    && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-codex-sidecar   && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-run-contract    && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-host            && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-durable-run     && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-agent-interop   && python3 -m unittest discover -s tests"
	@echo "  cd components/northstar-kernel          && python3 -m unittest discover -s tests"
	@echo ""
	@echo "TypeScript face (no npm install, no build: node runs the .ts sources directly):"
	@echo "  cd components/northstar-agent-runtime/sdk-ts && node --experimental-strip-types --test \"test/*.test.ts\""

demo:
	sh examples/demo/run_offline.sh

code-security-lab:
	python3 scripts/run-code-security-lab.py run

radar-check:
	python3 -m unittest discover -s scripts/tests -p 'test_ecosystem_radar.py'
	python3 scripts/ecosystem-radar.py check
	python3 scripts/ecosystem-radar.py render
	git diff --exit-code -- docs/research/agent-ecosystem-radar-2026-12-10.zh-CN.md

test:
	@set -e; \
	for c in northstar-codex-sidecar northstar-egress-sidecar northstar-run-contract northstar-run-evidence \
	         northstar-host \
	         northstar-durable-run northstar-agent-interop northstar-kernel northstar-agent-runtime; do \
		echo "== $$c =="; \
		(cd components/$$c && python3 -m unittest discover -s tests -p 'test_*.py'); \
	done; \
	$(MAKE) --no-print-directory ts-test; \
	echo "== repository documentation =="; \
	(cd tests && python3 -m unittest discover -s . -p 'test_*.py')

# The node run is guarded rather than assumed: native type stripping is available from 22.6;
# older 22.x releases require the explicit experimental flag below. A build image without node
# must stay green instead of failing on a missing tool. The contract the
# TypeScript face mirrors is checked from Python as well (tests/test_typescript_sdk.py), which is
# what makes that skip safe rather than a hole.
ts-test:
	@if node -e 'const [maj, min] = process.versions.node.split(".").map(Number); process.exit(maj > 22 || (maj === 22 && min >= 6) ? 0 : 1)' >/dev/null 2>&1; then \
		echo "== TypeScript face (node) =="; \
		(cd components/northstar-agent-runtime/sdk-ts && node --experimental-strip-types --test "test/*.test.ts"); \
	else \
		echo "skip: TypeScript face needs node >= 22.6 (found: $$(node --version 2>/dev/null || echo none))"; \
	fi

install:
	python3 -m venv .venv
	./.venv/bin/python -m pip install --upgrade pip
	./.venv/bin/pip install ./components/northstar-run-contract
	./.venv/bin/pip install ./components/northstar-run-evidence
	./.venv/bin/pip install ./components/northstar-host
	./.venv/bin/pip install ./components/northstar-durable-run
	./.venv/bin/pip install ./components/northstar-agent-interop
	./.venv/bin/pip install ./components/northstar-kernel
	./.venv/bin/pip install ./components/northstar-agent-runtime
	@echo "installed into .venv:"
	@./.venv/bin/pip list 2>/dev/null | grep -i northstar

# Public governance scorecard (P5). Offline, deterministic, no API key.
# Same entry as `bin/northstar bench` / `northstar bench` after install.
bench:
	@echo "== governance bench =="
	@if [ -x bin/northstar ]; then \
		bin/northstar bench; \
	else \
		(cd components/northstar-agent-runtime && python3 -m cli bench); \
	fi

# Install-from-clean-venv smoke (P5 readiness). Does not publish; does not
# drop the .dev suffix. Uses a throwaway directory so a developer's .venv is
# never touched. Implemented as a small shell script for dash/bash portability.
install-smoke:
	@sh examples/install_smoke.sh

# Requires security/requirements.txt, pytest and PyYAML. No production keys.
security-test:
	@PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q security/tests security/native_tests security/cicd-evidence-integration/tests security/cicd-evidence-integration/security-evidence-contract/tests

security-lab:
	@PYTHONDONTWRITEBYTECODE=1 python3 security/run-native-security-lab.py --json
