# unaot

a parser / reverse-engineering tool for **WAMR `.aot` files**, written in c.

[WAMR](https://github.com/bytecodealliance/wasm-micro-runtime) (WebAssembly Micro
Runtime, Bytecode Alliance) is a leading embedded wasm runtime - it ships in IoT,
edge, automotive and TEE firmware. its AOT compiler `wamrc` turns a `.wasm` module
into a **proprietary `.aot` container** that wraps AOT-compiled *native* code plus
WAMR metadata, and this is what lands on-device when the interpreter is too slow.

unlike plain `.wasm` (well tooled: wabt, JEB, Ghidra loaders), the **`.aot`
container has no public reverse-engineering tooling**. unaot cracks it: header,
section table, target info, and it points at the native `TEXT` blob so it can be
handed to a native disassembler / Ghidra with recovered layout.

read-only. unaot never executes the embedded native code, and every read is
bounds-checked (WAMR's own aot loader has had memory-safety CVEs, e.g.
CVE-2024-34251 - a good reason not to trust a `.aot` blob).

## status

working container parser. milestones:

1. **[done] parse** - magic/version, section table (4-aligned), `TARGET_INFO`
   decode (arch / machine / endianness / word size). validated on real `.aot` at
   **x86_64, aarch64, riscv64, thumb** (arm).
2. **[done] EXPORT + FUNCTION** - recover exported names and the func-index ->
   TEXT-offset table, joined into a **symbolized function table** (arch-aware,
   with a validated func_count). colorized terminal output.
3. **[done] RELOCATION** - decode the symbol table + relocation groups; `.text`
   relocs become **cross-references inside the native code**, mapped back to their
   containing function (e.g. `fib`'s recursive self-call). x86_64/aarch64/riscv
   reloc-type names.
4. **[done] native handoff** - map the `TEXT` blob in Ghidra, name functions from
   `EXPORT` + `FUNCTION`, and add verified internal call references.
5. **[later] fast-interpreter mode** - WAMR's non-AOT interpreter bytecode
   (a separate, more "bytecode-decompiler"-shaped target; also a live attack
   surface, cf. CVE-2025-64713).

## build

```bash
gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Isrc -o unaot src/main.c
```

![img](./img/2026-12-10_09-25.png)

## usage

```bash
unaot file.aot     # colorized: header + sections + target info + exports +
                   # symbolized function table + .text cross-references
```

## blog walkthrough

The first three posts document the parser, symbol recovery, and relocation analysis:

- [Part 1: parsing the WAMR AOT container](https://cocomelonc.github.io/reverse/2026/09/30/wasm-aot-reversing-1.html)
- [Part 2: recovering function names](https://cocomelonc.github.io/reverse/2026/10/12/wasm-aot-reversing-2.html)
- [Part 3: decoding relocations](https://cocomelonc.github.io/reverse/2026/10/20/wasm-aot-reversing-3.html)

Download the pinned WAMR 2.4.5 compiler used in the examples, then build and inspect the small C module:

```bash
curl -L -o /tmp/wamrc.tar.gz \
  https://github.com/bytecodealliance/wasm-micro-runtime/releases/download/WAMR-2.4.5/wamrc-2.4.5-x86_64-ubuntu-22.04.tar.gz
tar xzf /tmp/wamrc.tar.gz -C /tmp

clang --target=wasm32 -O2 -nostdlib \
  -Wl,--no-entry -Wl,--export-all \
  -o /tmp/add.wasm reference/corpus/add.c
/tmp/wamrc -o /tmp/add.aot /tmp/add.wasm

gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Isrc -o unaot src/main.c
./unaot --no-color --imports 0 /tmp/add.aot
```

The same Wasm input can be compiled for AArch64 and parsed without executing its native code:

```bash
/tmp/wamrc --target=aarch64 -o /tmp/add_aarch64.aot /tmp/add.wasm
./unaot --no-color --imports 0 /tmp/add_aarch64.aot
```

Part 3 follows an x86-64 relocation to its actual `call` instruction. These offsets describe the build shown in that post; different compiler versions can change them:

```bash
xxd -g 1 -s 0x18e -l 5 /tmp/add.aot
dd if=/tmp/add.aot of=/tmp/text.bin bs=1 skip=340 count=84 status=none
objdump -D -b binary -m i386:x86-64 /tmp/text.bin
```

### Part 1: container and target architecture

![Part 1: parsed AOT sections and native TEXT location](./img/part-1-aot-sections.png)

### Part 2: named functions

![Part 2: symbolized function table for the sample module](./img/part-2-symbolized-functions.png)

### Part 3: relocations and a real AITRIOS sample

![Part 3: relocation mapped to the recursive fib call](./img/part-3-relocation-xref.png)

![Part 3: Sony AITRIOS AOT v3 sections, functions, and exports](./img/part-3-aitrios-aot-v3.png)

## ghidra loader

`ghidra/` has a loader that maps the native TEXT into a Ghidra program with the
right processor, names + disassembles functions (from EXPORT+FUNCTION), and turns
`.text` relocations into cross-references. two front ends, same logic:

- **`AotLoader.java`** - native GhidraScript (no PyGhidra needed). headless, and it
  persists to a project:
  ```sh
  analyzeHeadless <proj> t -import x.aot -loader BinaryLoader \
      -processor x86:LE:64:default -scriptPath ghidra -postScript AotLoader.java x.aot
  ```
- **`AotLoader.py`** - PyGhidra / GUI. in the GUI: import the .aot (Raw Binary +
  the arch's language), then run the script. headless one-shot (self-creates a
  program matching the .aot arch):
  ```sh
  ghidra/pyghidra-load.sh x.aot         # wrapper around the pyghidra venv
  ```
  the `.py` also runs standalone as a plain analyzer: `python3 ghidra/AotLoader.py x.aot`.

validated on real `.aot` at x86_64 / aarch64 / riscv64 (functions named, e.g. `fib`,
and `fib`'s recursive self-call recovered as a code xref). also validated on a real
third-party program - the **Asteroidz** wasm game cartridge (WasmCart, WAMR) AOT-
compiled to a 1.2 MB `.aot`: unaot recovers **887 functions** (entry points `boot` /
`frame` / `_initialize` named) and the loader defines them all with **4285 code
cross-references** in Ghidra.

## format

see `docs/FORMAT.md` - the `.aot` container reverse-engineered from real bytes and
the WAMR source (aot version 5/6, magic `\0aot`).

## license

mit. see `LICENSE`.
