NAME=blocklist
VERSION=1.2.12

SBIN_FILES=blocklist.pl
ETC_FILES=blocklist.conf blacklist whitelist

PKG_DIR=pkg
PKG_NAME=$(NAME)-$(VERSION)
PKG=$(PKG_DIR)/$(PKG_NAME).tar.gz
SIG=$(PKG_DIR)/$(PKG_NAME).asc

# Destination root for a staged installation.
PREFIX?=
SBIN_DIR=$(PREFIX)/sbin
ETC_DIR=$(PREFIX)/etc/$(NAME)
SYSTEMD_DIR=$(PREFIX)/usr/lib/systemd/system

pkg:
	mkdir -p $(PKG_DIR)

$(PKG): pkg
	git archive --output=$(PKG) --prefix=$(PKG_NAME)/ HEAD

build: $(PKG)

$(SIG): $(PKG)
	gpg --sign --detach-sign --armor $(PKG)

sign: $(SIG)

clean:
	rm -f $(PKG) $(SIG)

all: $(PKG) $(SIG)

test:
	perl -c blocklist.pl
	sh tests/install.sh
	sh tests/atomic-refresh.sh

tag:
	git tag v$(VERSION)
	git push --tags

release: $(PKG) $(SIG) tag

install:
	mkdir -p "$(SBIN_DIR)" "$(ETC_DIR)" "$(SYSTEMD_DIR)"
	install -m 0755 $(SBIN_FILES) "$(SBIN_DIR)/"
	install -m 0644 systemd/blocklist.service systemd/blocklist.timer "$(SYSTEMD_DIR)/"
	@set -e; for file in $(ETC_FILES); do \
		dest="$(ETC_DIR)/$$file"; \
		if [ -e "$$dest" ] || [ -L "$$dest" ]; then continue; fi; \
		tmp=$$(mktemp "$(ETC_DIR)/.$$file.XXXXXXXX"); \
		trap 'rm -f -- "$$tmp"' EXIT; \
		install -m 0644 "$$file" "$$tmp"; \
		mv -nT "$$tmp" "$$dest"; \
		rm -f -- "$$tmp"; \
	done

uninstall:
	rm -f "$(SBIN_DIR)/$(SBIN_FILES)"
	rm -f "$(SYSTEMD_DIR)/blocklist.service" "$(SYSTEMD_DIR)/blocklist.timer"
	rm -rf "$(ETC_DIR)"


.PHONY: build sign clean test tag release install uninstall all
