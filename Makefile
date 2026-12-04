IMAGE ?= call-ledger-audit
DOCKER ?= docker
DOCKER_BUILD_FLAGS ?=

.PHONY: run check
run:
	$(DOCKER) build $(DOCKER_BUILD_FLAGS) -t $(IMAGE) .
	$(DOCKER) run --rm --network none --cap-drop ALL --security-opt no-new-privileges $(IMAGE)

check:
	uv run --locked mypy
	uv run --locked python -m pytest -p no:cacheprovider
