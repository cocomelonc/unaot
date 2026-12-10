# wasm-4 game carts (demo corpus)

third-party games from https://wasm4.org/play (`/carts/<slug>.wasm`), aot-compiled
locally with `reference/wamrc` (v5) for x86_64 / aarch64 / riscv64.
carts: 2048, cosmic-inw4ders, earth-invaders, escape-guldur, glowfish-chess,
ioccc98flightsim. all 18 .aot parse (rc=0). carts import `env.*` host funcs ->
also exercise the import_func_count gap.
license: per-cart, check each author's terms before redistributing in a public repo.
