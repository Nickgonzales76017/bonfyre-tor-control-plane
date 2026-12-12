CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11
CFLAGS += -D_POSIX_C_SOURCE=200809L -I../../lib/libbonfyre/include
SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS := $(shell pkg-config --libs libsodium 2>/dev/null || echo -lsodium)
ROOT := ../..
TARGET := bonfyre-tor
.PHONY: all test clean
all: $(TARGET)
generated/typed_queries.h: queries/fragment_tor.cue
	bun ../../scripts/compile-store-queries.mjs --write --owner=cmd/BonfyreTor
$(TARGET): src/main.c generated/typed_queries.h generated/store_schema.h
	$(CC) $(CFLAGS) $(SODIUM_CFLAGS) -o $@ src/main.c -lsqlite3 $(SODIUM_LIBS)
test: $(TARGET)
	bash ./tests/smoke.sh ./$(TARGET)
clean:
	rm -f $(TARGET)
