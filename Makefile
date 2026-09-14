.PHONY: test smoke chaos router router-trace install-test fmt lint comment-lint man-lint \
        doc-lint fuzz fuzz-all fuzz-seed fuzz-coverage fuzz-sanitizer-ab container \
        seccomp-profile install uninstall

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
SYSCONFDIR ?= /etc
DESTDIR ?=

USER_PREFIX := $(if $(HOME),$(filter $(HOME) $(HOME)/%,$(PREFIX)))
ifeq ($(USER_PREFIX),)
UNIT_KIND := system
UNIT_SRC := contrib/systemd/system/clove.service
UNITDIR ?= $(PREFIX)/lib/systemd/system
UNIT_ENABLE := systemctl daemon-reload && systemctl enable --now clove
else
UNIT_KIND := user
UNIT_SRC := contrib/systemd/user/clove.service
UNITDIR ?= $(PREFIX)/share/systemd/user
UNIT_ENABLE := systemctl --user daemon-reload && systemctl --user enable --now clove
endif

test:
	cargo test --workspace

smoke:
	cargo build --workspace
	./ci/smoke.sh

chaos:
	cargo build --workspace
	./ci/chaos.sh

router:
	cargo build --workspace
	./ci/router.sh

router-trace:
	cargo build --workspace
	./ci/router.sh --trace

install-test:
	./ci/install.sh

TARGET ?= bencode
SECS ?= 60
fuzz:
	cargo +nightly fuzz run $(TARGET) -- -max_total_time=$(SECS) \
		-max_len=$$(./ci/fuzz.sh --max-len $(TARGET))

SCALE ?= 1
fuzz-all:
	@./ci/fuzz.sh $(if $(QUICK),--quick,--scale $(SCALE)) $(if $(SEED),--seed)

fuzz-seed:
	@./ci/fuzz-seed.sh

fuzz-coverage:
	@./ci/fuzz-coverage.sh $(ARGS)

fuzz-sanitizer-ab:
	@./ci/fuzz-sanitizer-ab.sh $(ARGS)

man-lint:
	@if ! command -v mandoc >/dev/null 2>&1; then \
		echo "man-lint: SKIP (mandoc is not installed; apt install mandoc)"; \
		exit 0; \
	fi; \
	fail=0; for page in man/*; do \
		out=$$(mandoc -T lint -W warning "$$page" 2>&1 \
			| grep -v 'referenced manual not found'); \
		if [ -n "$$out" ]; then echo "$$out"; fail=1; fi; \
	done; \
	[ $$fail -eq 0 ] && echo "man-lint: ok"

doc-lint:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

IMAGE ?= clove:dev
container:
	docker build -f contrib/container/Containerfile -t $(IMAGE) .

seccomp-profile:
	@./ci/seccomp-profile.sh $(if $(WRITE),--write,--check)

install:
	cargo build --workspace --release
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 target/release/cloved $(DESTDIR)$(BINDIR)/cloved
	install -m 0755 target/release/clove $(DESTDIR)$(BINDIR)/clove
	install -d $(DESTDIR)$(MANDIR)/man1 $(DESTDIR)$(MANDIR)/man5 \
		$(DESTDIR)$(MANDIR)/man7 $(DESTDIR)$(MANDIR)/man8
	install -m 0644 man/clove.1 $(DESTDIR)$(MANDIR)/man1/clove.1
	install -m 0644 man/clove.conf.5 $(DESTDIR)$(MANDIR)/man5/clove.conf.5
	install -m 0644 man/clove-api.7 $(DESTDIR)$(MANDIR)/man7/clove-api.7
	install -m 0644 man/cloved.8 $(DESTDIR)$(MANDIR)/man8/cloved.8
	install -d $(DESTDIR)$(UNITDIR)
	sed -e 's|@BINDIR@|$(BINDIR)|g' -e 's|@SYSCONFDIR@|$(SYSCONFDIR)|g' \
		$(UNIT_SRC) > $(DESTDIR)$(UNITDIR)/clove.service
	chmod 0644 $(DESTDIR)$(UNITDIR)/clove.service
	@set -e; conf="$(DESTDIR)$(SYSCONFDIR)/clove/clove.conf"; \
	if [ "$(UNIT_KIND)" = system ]; then \
		install -d "$(DESTDIR)$(SYSCONFDIR)/clove"; \
		if [ -d "$$conf" ]; then \
			echo "$$conf is a directory; move it away and run make install again" >&2; \
			exit 1; \
		elif [ -e "$$conf" ] || [ -L "$$conf" ]; then \
			echo "kept the existing $$conf"; \
		else \
			install -m 0644 contrib/systemd/system/clove.conf "$$conf"; \
			echo "installed $$conf"; \
		fi; \
	fi
	@echo
	@echo "installed the $(UNIT_KIND) unit at $(DESTDIR)$(UNITDIR)/clove.service"
	@echo "to run clove under it:  $(UNIT_ENABLE)"
	@[ "$(UNIT_KIND)" = system ] || echo "note: a user unit cannot apply the \
IPAddressDeny= clearnet lock (Layer 3)"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/cloved $(DESTDIR)$(BINDIR)/clove
	rm -f $(DESTDIR)$(MANDIR)/man1/clove.1 \
		$(DESTDIR)$(MANDIR)/man5/clove.conf.5 \
		$(DESTDIR)$(MANDIR)/man7/clove-api.7 \
		$(DESTDIR)$(MANDIR)/man8/cloved.8
	rm -f $(DESTDIR)$(UNITDIR)/clove.service

fmt:
	cargo fmt --all --check

lint: comment-lint
	cargo clippy --workspace --all-targets -- -D warnings

comment-lint:
	python3 -B tools/no_comments_test.py
	python3 tools/no_comments.py
