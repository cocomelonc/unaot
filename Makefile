CC     ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic
BIN     = unaot

WAMRC   = reference/wamrc
CORPUS  = reference/corpus

.PHONY: all clean corpus test

all: $(BIN)

$(BIN): src/main.c src/reader.h
	$(CC) $(CFLAGS) -Isrc -o $@ src/main.c

# compile C -> wasm (clang) -> .aot (prebuilt wamrc) corpus
corpus:
	@mkdir -p $(CORPUS)
	@for c in $(CORPUS)/*.c; do \
		[ -e "$$c" ] || continue; \
		w="$${c%.c}.wasm"; a="$${c%.c}.aot"; \
		clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-all -o "$$w" "$$c"; \
		"$(WAMRC)" -o "$$a" "$$w" >/dev/null 2>&1 && echo "gen $$a"; \
	done

test: $(BIN)
	@fail=0; for a in $(CORPUS)/*.aot; do \
		[ -e "$$a" ] || continue; \
		printf 'parse %-40s ... ' "$$a"; \
		if ./$(BIN) "$$a" >/dev/null; then echo ok; else echo FAIL; fail=1; fi; \
	done; exit $$fail

clean:
	rm -f $(BIN)
