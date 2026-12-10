# WAMR `.aot` container format (reverse-engineered)

reference: WAMR (wasm-micro-runtime). the prebuilt `wamrc` **2.4.5** emits AOT
**version 5**; the source at `AOT_CURRENT_VERSION` is at **6** (master). the format
is versioned and not stable across releases - treat the version field as
load-bearing (older shipping firmware may be v3/v4).

all multi-byte reads in WAMR's aot loader are **alignment-aware**: the pointer is
rounded up to the field's width before each read. in practice every section header
starts on a 4-byte boundary (padding bytes appear between sections).

## file layout

```bash
u32 magic     = 0x746f6100   ("\0aot", mirrors wasm's "\0asm")
u32 version   = 5 (wamrc 2.4.5) | 6 (master)
sections:  [ u32 type | u32 size | u8 body[size] ]  (each header 4-aligned)
```

## section types (`aot_runtime.h`)

| id  | name          | contents                                              |
|-----|---------------|-------------------------------------------------------|
| 0   | TARGET_INFO   | arch / machine / abi / endianness / feature flags     |
| 1   | INIT_DATA     | memory, table, global init; import info               |
| 2   | TEXT          | **AOT-compiled native machine code** (per target arch)|
| 3   | FUNCTION      | per-function metadata, text offsets, func-type index  |
| 4   | EXPORT        | exported names -> index/kind                          |
| 5   | RELOCATION    | relocations to apply into TEXT/data at load           |
| 6   | SIGNATURE     | (reserved/unused)                                     |
| 100 | CUSTOM        | custom (e.g. names, native-symbol lists)              |

## TARGET_INFO body (`load_target_info_section`)

| off | type    | field         | notes                                   |
|-----|---------|---------------|-----------------------------------------|
| 0   | u16     | bin_type      | bit0: big-endian; bit1: 64-bit          |
| 2   | u16     | abi_type      |                                         |
| 4   | u16     | e_type        | 1 = REL, (XIP otherwise)                |
| 6   | u16     | e_machine     | ELF machine: 0x3e x86_64, 0xb7 aarch64, 0xf3 riscv, 0x28 arm, 0xdc xtensa |
| 8   | u32     | e_version     |                                         |
| 12  | u32     | e_flags       |                                         |
| 16  | u64     | feature_flags |                                         |
| 24  | u64     | reserved      |                                         |
| 32  | char[16]| arch          | NUL-terminated, e.g. "x86_64", "aarch64v8", "riscv64" |

(body size = 48 bytes.)

## worked example (`reference/corpus/add.aot`, x86_64)

```bash
0x00: 00 61 6f 74   magic "\0aot"
0x04: 05 00 00 00   version 5
0x08: TARGET_INFO(48)  -> e_machine 0x3e, arch "x86_64"
0x48: INIT_DATA(256)
0x150: TEXT(88)        -> native x86_64 code
0x1b0: FUNCTION(60)
0x1f4: EXPORT(269)
0x304: RELOCATION(80)  -> ends at EOF (0x35c)
```

## EXPORT section body (`load_exports` / `load_string`)

```bash
u32 export_count
repeat export_count times:
  u32   index         (align 4)
  u8    kind          (0 func, 1 table, 2 memory, 3 global, 4 tag)
  string name         (align 2; u16 len; then len bytes, trailing '\0' counted in len)
```

this is the symbol source: `kind=func` entries map a **wasm function index -> name**.
combined with the FUNCTION section (function index -> TEXT offset) it yields named
symbols over the native TEXT blob.

## FUNCTION section body (`load_function_section`)

```bash
text_offsets[func_count]        each u64 on a 64-bit target, else u32 (offset into TEXT)
func_type_indexes[func_count]   u32 each
[ max_local_cell_nums[func_count], max_stack_cell_nums[func_count] ]  u32 each,
                                only when the module was built with AOT stack frames
```

gotcha: **`func_count` is NOT in this section** - it lives deep inside INIT_DATA
(after memory/table/type/import-global/global/import-func info). unaot avoids that
whole parse by deriving `func_count` from the section size and the target word size,
then **validating**: every text offset must be `< TEXT size` and non-decreasing. it
first tries the no-stack-frame layout `(word+4)` per func, then the stack-frame
layout `(word+4+8)`; the one whose offsets validate wins. (in practice the prebuilt
wamrc emits stack-frame arrays, so the second layout is the common hit.)

symbolization: defined function `i` sits at `TEXT + text_offsets[i]`; its name is the
EXPORT entry with `kind=func, index == import_func_count + i` (unaot assumes
`import_func_count == 0`, true for self-contained modules).

## RELOCATION section body (`load_relocation_section`)

```bash
u32 symbol_count
u32 symbol_offsets[symbol_count]      -- byte offset of each symbol into str_buf
u32 total_string_len
u8  str_buf[total_string_len]         -- each symbol: u16 len + bytes (trailing '\0' in len)
(align 4)
u32 group_count
per group:
  u32 name_index                      -- -> group name via symbol table (e.g. ".rela.text")
  u32 relocation_count
  per reloc:
    offset  (u64 on 64-bit target, else u32)   -- where to patch (in the named section)
    addend  (u64/u32)
    u32 relocation_type                          -- arch-specific (R_X86_64_*, R_AARCH64_*, R_RISCV_*)
    u32 symbol_index                             -- -> target symbol via symbol table
```

relocations in the `.rela.text` group are the **cross-references inside the native
code**: a call/data reference at TEXT `offset` to a target symbol. WAMR names
defined functions `aot_func#N`, so a `.text` reloc to `aot_func#2` at an offset
inside function `f` means "f references defined-func 2". unaot maps the offset back
to its containing function (via the FUNCTION table) and prints the xref.

worked example (add.aot, x86_64): `.rela.text off=0x3b R_X86_64_PLT32 -> aot_func#2
in fib` = fib's recursive self-call. same on aarch64 (`R_AARCH64_CALL26`) and riscv
(`R_RISCV_CALL_PLT`).

## what the RE tool does with this

1. parse the container, pick out `TARGET_INFO` -> know the native arch.
2. carve `TEXT` -> the native blob to disassemble.
3. use `FUNCTION` (text offsets) + `EXPORT` (names) + `RELOCATION` to recover
   function boundaries, names and cross-references -> feed a native disassembler
   or a Ghidra loader with real symbols instead of a raw blob.

## open work

- [done] decode EXPORT (function/global/memory names + indices).
- [done] decode FUNCTION (func index -> TEXT offset) + join with EXPORT into a
  symbolized function table (arch-aware, validated func_count).
- decode RELOCATION bodies (cross-references into TEXT/data).
- emit a Ghidra loader script (arch + section map + function symbols).
- handle older aot versions (v3/v4) seen in shipping firmware; parse INIT_DATA to
  get exact import_func_count (drop the ==0 assumption).
