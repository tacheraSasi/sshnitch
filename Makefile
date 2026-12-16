# sshnitch - common chores.
#
#   make                                    show help
#   make build                              native binary in zig-out/bin
#   make test                               unit tests
#   make dist                               static linux binaries + checksums
#   make install                            install to $(PREFIX)/bin
#   make release                            auto-bump patch, test, commit, tag, push
#   make release VERSION=0.2.0              release an explicit version
#
# `make release` never force-pushes and refuses to run on a dirty tree or a
# branch other than main. Pushing the tag is what starts the Release workflow.

SHELL := /bin/sh

PREFIX ?= /usr/local
DESTDIR ?=
VERSION ?=
REPO ?= tacherasasi/sshnitch
ZIG ?= zig

CURRENT_VERSION := $(shell sed -n 's/^[[:space:]]*\.version = "\(.*\)".*/\1/p' build.zig.zon)

.PHONY: help build test fmt fmt-check check dist install clean version release release-watch

help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the native binary
	$(ZIG) build

test: ## Run unit tests
	$(ZIG) build test --summary all

fmt: ## Format sources
	$(ZIG) fmt build.zig src/*.zig

fmt-check: ## Verify formatting without writing
	$(ZIG) fmt --check build.zig src/*.zig

check: fmt-check test ## Format check plus tests

dist: ## Build static linux-musl binaries for x86_64 and aarch64
	@mkdir -p dist
	$(ZIG) build -Dtarget=x86_64-linux-musl -Doptimize=small --prefix build/x86_64
	$(ZIG) build -Dtarget=aarch64-linux-musl -Doptimize=small --prefix build/aarch64
	cp build/x86_64/bin/sshnitch dist/sshnitch-linux-x86_64
	cp build/aarch64/bin/sshnitch dist/sshnitch-linux-aarch64
	@cd dist && for f in sshnitch-linux-x86_64 sshnitch-linux-aarch64; do \
		if command -v sha256sum >/dev/null 2>&1; then sha256sum "$$f" > "$$f.sha256"; \
		else shasum -a 256 "$$f" > "$$f.sha256"; fi; done
	@ls -l dist

install: build ## Install to $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 zig-out/bin/sshnitch $(DESTDIR)$(PREFIX)/bin/sshnitch

clean: ## Remove build output
	rm -rf .zig-cache zig-out build dist

version: ## Print the current version
	@echo $(CURRENT_VERSION)

release: ## Auto-bump patch and publish (or VERSION=x.y.z)
	@set -eu; \
	version="$(VERSION)"; \
	current="$(CURRENT_VERSION)"; \
	if [ -z "$$version" ]; then 		version=$$(echo "$$current" | awk -F. '{print $$1"."$$2"."$$3+1}'); 	fi; \
	tag="v$$version"; \
	echo "sshnitch release: $$tag (current $$current)"; \
	echo "$$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { \
		echo "error: VERSION must look like 1.2.3"; exit 1; }; \
	[ "$$(git rev-parse --abbrev-ref HEAD)" = "main" ] || { \
		echo "error: releases are cut from main"; exit 1; }; \
	[ -z "$$(git status --porcelain)" ] || { \
		echo "error: working tree is dirty; commit or stash first"; exit 1; }; \
	git fetch --tags --quiet; \
	if git rev-parse -q --verify "refs/tags/$$tag" >/dev/null || \
		git ls-remote --exit-code --tags origin "refs/tags/$$tag" >/dev/null 2>&1; then \
		next=$$(echo "$$current" | awk -F. '{print $$1"."$$2"."$$3+1}'); \
		echo "error: $$tag already exists; try: make release VERSION=$$next"; exit 1; \
	fi; \
	if [ "$$version" != "$$current" ]; then \
		echo "bumping $$current -> $$version"; \
		sed "s/^\([[:space:]]*\.version = \).*/\1\"$$version\",/" \
			build.zig.zon > build.zig.zon.tmp && mv build.zig.zon.tmp build.zig.zon; \
		sed "s/^pub const version = \".*\";/pub const version = \"$$version\";/" \
			src/cli.zig > src/cli.zig.tmp && mv src/cli.zig.tmp src/cli.zig; \
		$(ZIG) fmt build.zig src/*.zig >/dev/null; \
		$(ZIG) build test --summary all; \
		git add build.zig.zon src/cli.zig; \
		git commit -m "chore(release): $$tag"; \
	fi; \
	git tag -a "$$tag" -m "sshnitch $$tag"; \
	git push origin main; \
	git push origin "$$tag"; \
	echo; \
	echo "pushed $$tag; the Release workflow is building it:"; \
	echo "  https://github.com/$(REPO)/releases/tag/$$tag"; \
	echo "watch with: make release-watch"

release-watch: ## Watch the latest Release workflow
	@gh run list --workflow Release --limit 1 --json databaseId \
		-q '.[0].databaseId' | xargs -I{} gh run watch {} --exit-status
