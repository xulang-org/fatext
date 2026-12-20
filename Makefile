PYTHON ?= python3

.PHONY: all site sign-registry verify clean

all: site verify

site:
	$(PYTHON) scripts/build_site.py --out www

sign-registry:
	$(PYTHON) scripts/sign_static_artifacts.py --www www

verify:
	$(PYTHON) scripts/verify_vectors.py
	$(PYTHON) scripts/verify_relay_registry.py --now 0
	$(PYTHON) scripts/sign_static_artifacts.py --www www --verify
	$(PYTHON) scripts/test_static_site.py

clean:
	rm -rf www/

