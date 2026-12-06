.PHONY: test lint java iac vectors check fixtures
PY ?= python3

test:      ## unit, contract and negative tests (moto, no AWS)
	$(PY) -m pytest -q
lint:
	ruff check . && ruff format --check .
java:      ## JUnit against the shared SigV4 vectors (needs Maven Central)
	mvn -B -f clients/java/pom.xml verify
iac:
	cfn-lint infra/template.yaml bootstrap/portfolio-bootstrap.yaml
	$(PY) tools/check_cycles.py infra/template.yaml
	checkov -f infra/template.yaml -f bootstrap/portfolio-bootstrap.yaml --framework cloudformation --compact --quiet
vectors:   ## fails if the committed vectors drift from botocore
	$(PY) tools/gen_sigv4_vectors.py | diff - contracts/sigv4-vectors.json
check: lint test vectors iac
fixtures:
	$(PY) tools/fixtures.py --count 10
