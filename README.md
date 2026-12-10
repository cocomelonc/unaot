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
   reloc-type names. **[next]** emit a Ghidra loader (arch + section map + symbols
   + xrefs), then handle older aot versions / exact import_func_count.
3. **[next] native handoff** - carve the `TEXT` blob and emit a Ghidra loader /
   sidecar (base address, arch, function symbols from EXPORT+relocs).
4. **[later] fast-interpreter mode** - WAMR's non-AOT interpreter bytecode
   (a separate, more "bytecode-decompiler"-shaped target; also a live attack
   surface, cf. CVE-2025-64713).

## build

```sh
make            # builds ./unaot
make corpus     # clang C->wasm + prebuilt wamrc -> reference/corpus/*.aot
make test       # parse every corpus .aot without a reader error
```

`make corpus` needs `clang` (wasm32 backend) and the prebuilt `reference/wamrc`
(WAMR release binary; the AOT compiler).

## usage

```sh
unaot file.aot     # colorized: header + sections + target info + exports +
                   # symbolized function table + .text cross-references
```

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
