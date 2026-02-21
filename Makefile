.PHONY: all fmt validate test fixtures check trivy

TF_DIRS := $(wildcard modules/*) $(wildcard examples/*)

all: fmt validate test check

fmt:
	terraform fmt -check -recursive
	opa fmt --fail -l policy

validate:
	@for d in $(TF_DIRS); do \
		echo "== $$d"; \
		terraform -chdir=$$d init -backend=false -input=false >/dev/null && terraform -chdir=$$d validate || exit 1; \
	done

test:
	opa check --strict policy
	opa test policy

fixtures:
	scripts/plan-fixture.sh

check:
	scripts/check-fixtures.sh

trivy:
	trivy config --exit-code 1 --skip-dirs fixtures --ignorefile .trivyignore .
