# Hardened Server Platform (HSP) — Post-Deploy Smoke Check Build (Rocky Linux 9)
# Builds ONLY the 5-second hsp-ctl smoke check (not compliance evidence; use OpenSCAP).

CC      ?= gcc
PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin

CFLAGS  := -std=c11 -Wall -Wextra -Werror -Wformat=2 -Wshadow \
           -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Isrc/common
LDFLAGS := -pie -Wl,-z,relro,-z,now

ASAN_CFLAGS  := -std=c11 -Wall -Wextra -Werror -Wformat=2 -g -O1 \
                -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc/common
ASAN_LDFLAGS := -fsanitize=address,undefined

BUILD_DIR := build/bin
TEST_DIR  := build/tests
COMMON_SRC := src/common/hsp_common.c

.PHONY: all clean install test asan sbom help

all: $(BUILD_DIR)/hsp-ctl

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(TEST_DIR):
	@mkdir -p $(TEST_DIR)

$(BUILD_DIR)/hsp-ctl: src/hsp-ctl/main.c $(COMMON_SRC) src/common/hsp_common.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ src/hsp-ctl/main.c $(COMMON_SRC) $(LDFLAGS)

$(TEST_DIR)/test_hsp_common: tests/unit/test_hsp_common.c $(COMMON_SRC) src/common/hsp_common.h | $(TEST_DIR)
	$(CC) $(ASAN_CFLAGS) -o $@ tests/unit/test_hsp_common.c $(COMMON_SRC) $(ASAN_LDFLAGS)

test: $(TEST_DIR)/test_hsp_common all
	@echo "[HSP] Running ASan/UBSan C unit test suite..."
	./$(TEST_DIR)/test_hsp_common
	@echo "[HSP] Verifying ELF security hardening (PIE + Full RELRO)..."
	readelf -h "$(BUILD_DIR)/hsp-ctl" | grep -q "DYN"
	readelf -l "$(BUILD_DIR)/hsp-ctl" | grep -q "GNU_RELRO"
	readelf -d "$(BUILD_DIR)/hsp-ctl" | grep -q "BIND_NOW"
	@echo "  OK: $(BUILD_DIR)/hsp-ctl (PIE + Full RELRO)"

asan: | $(TEST_DIR)
	$(CC) $(ASAN_CFLAGS) -o $(TEST_DIR)/hsp-ctl-asan src/hsp-ctl/main.c $(COMMON_SRC) $(ASAN_LDFLAGS)
	./$(TEST_DIR)/hsp-ctl-asan --version

install: all
	install -d -m 0755 $(BINDIR)
	install -m 0755 $(BUILD_DIR)/hsp-ctl $(BINDIR)/hsp-ctl

sbom:
	bash build/sbom/generate-sbom.sh

clean:
	rm -rf $(BUILD_DIR) $(TEST_DIR)

help:
	@echo "HSP Rocky Linux 9 Targets:"
	@echo "  make all     - Build hsp-ctl 5-second post-deploy smoke check"
	@echo "  make test    - Run ASan/UBSan unit tests and ELF hardening check"
	@echo "  make install - Install hsp-ctl to $(PREFIX)/bin"
	@echo "  make sbom    - Generate SPDX 2.3 SBOM & SHA-256 provenance"
