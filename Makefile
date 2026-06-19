UV ?= uv
PYTHON ?= python3
DIST_DIR ?= dist

.PHONY: build package clean install test

build: clean
	$(UV) build --out-dir $(DIST_DIR)

package: build

clean:
	rm -rf $(DIST_DIR) build
	find . -maxdepth 1 -type d -name '*.egg-info' -exec rm -rf {} +
	find src -type d -name '*.egg-info' -exec rm -rf {} +

install: build
	$(PYTHON) -m pip install --force-reinstall $(DIST_DIR)/ida_pro_mcp-*.whl

test:
	$(UV) run pytest
