# WAMR .aot loader / analyzer for Ghidra.
#
# parses a WAMR (WebAssembly Micro Runtime) .aot container, maps the native TEXT
# section into a memory block, names + disassembles functions (from EXPORT +
# FUNCTION), and turns .text relocations into cross-references. run it either:
#   * in the GUI  (Script Manager -> this script; it will ask for the .aot), or
#   * headless    (analyzeHeadless ... -postScript AotLoader.py /path/to/x.aot)
#
# the .aot parsing below is pure python (works under Jython and PyGhidra, and
# standalone under CPython for testing: `python3 AotLoader.py file.aot`).
#
#@category WASM.AOT
#@keybinding
#@menupath Tools.WAMR.Load AOT
#@toolbar
from __future__ import print_function

AOT_MAGIC = 0x746f6100
SEC = {0: "TARGET_INFO", 1: "INIT_DATA", 2: "TEXT", 3: "FUNCTION",
       4: "EXPORT", 5: "RELOCATION", 6: "SIGNATURE", 100: "CUSTOM"}

# ELF e_machine -> (arch name, ghidra languageID for 64-bit, ... for 32-bit)
MACHINE = {
    0x3e: ("x86_64",  "x86:LE:64:default"),
    0x03: ("i386",    "x86:LE:32:default"),
    0xb7: ("aarch64", "AARCH64:LE:64:v8A"),
    0x28: ("arm",     "ARM:LE:32:v7"),
    0xf3: ("riscv",   "RISCV:LE:64:RV64GC"),   # 32-bit handled in code
    0x08: ("mips",    "MIPS:BE:32:default"),
    0xdc: ("xtensa",  None),
}

# ------------------------------- pure parse ------------------------------- #
def _u16(b, o): return b[o] | (b[o + 1] << 8)
def _u32(b, o): return b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)
def _u64(b, o): return _u32(b, o) | (_u32(b, o + 4) << 32)
def _align(x, a): return (x + (a - 1)) & ~(a - 1)

def _cstr(b, o, n):
    """n bytes; drop a trailing NUL (WAMR counts it in the length)."""
    s = b[o:o + n]
    if s and s[-1] == 0:
        s = s[:-1]
    try:
        return s.decode("utf-8", "replace")
    except AttributeError:
        return "".join(chr(c) for c in s)

class Aot(object):
    def __init__(self):
        self.ok = False; self.version = 0; self.machine = 0
        self.arch = "?"; self.is64 = True
        self.text_off = 0; self.text_size = 0
        self.funcs = []          # list of {index, off, type}
        self.exports = {}        # func index -> name
        self.relocs = []         # {group, off, type, tname, sym, target_idx}

    def fname(self, i):
        return self.exports.get(i, "aot_func_%d" % i)

def _try_func_layout(b, body, size, is64, code_size, extra):
    wsz = 8 if is64 else 4
    entry = wsz + 4 + extra
    if entry == 0 or size % entry != 0:
        return None
    fc = size // entry
    if fc == 0 or fc > 65535:
        return None
    prev = -1
    offs = []
    for i in range(fc):
        o = _u64(b, body + i * 8) if is64 else _u32(b, body + i * 4)
        if o >= code_size or o < prev:
            return None
        prev = o; offs.append(o)
    return offs

def parse_aot(b):
    a = Aot()
    if len(b) < 8 or _u32(b, 0) != AOT_MAGIC:
        return a
    a.version = _u32(b, 4)
    p = 8
    reloc_body = reloc_size = None
    func_body = func_size = None
    while True:
        p = _align(p, 4)
        if p + 8 > len(b):
            break
        stype = _u32(b, p); ssize = _u32(b, p + 4); body = p + 8
        if ssize > len(b) - body:
            break
        if stype == 0:                       # TARGET_INFO
            bin_type = _u16(b, body); a.machine = _u16(b, body + 6)
            a.is64 = bool(bin_type & 2)
            a.arch = _cstr(b, body + 32, 16)
        elif stype == 2:                     # TEXT
            a.text_off = body; a.text_size = ssize
        elif stype == 3:                     # FUNCTION (needs TEXT seen first)
            func_body, func_size = body, ssize
        elif stype == 4:                     # EXPORT
            _parse_export(b, body, ssize, a)
        elif stype == 5:                     # RELOCATION (parse after funcs known)
            reloc_body, reloc_size = body, ssize
        p = body + ssize
    # FUNCTION after we know is64 + text_size
    if func_body is not None and a.text_size:
        offs = (_try_func_layout(b, func_body, func_size, a.is64, a.text_size, 0)
                or _try_func_layout(b, func_body, func_size, a.is64, a.text_size, 8))
        if offs:
            wsz = 8 if a.is64 else 4
            tbase = func_body + len(offs) * wsz
            for i, o in enumerate(offs):
                a.funcs.append({"index": i, "off": o,
                                "type": _u32(b, tbase + i * 4)})
    if reloc_body is not None:
        _parse_reloc(b, reloc_body, reloc_size, a)
    a.ok = True
    return a

def _parse_export(b, body, size, a):
    end = body + size; pos = body
    count = _u32(b, pos); pos += 4
    for _ in range(count):
        pos = _align(pos, 4)
        index = _u32(b, pos); pos += 4
        kind = b[pos]; pos += 1
        pos = _align(pos, 2)
        slen = _u16(b, pos); pos += 2
        if pos + slen > end:
            break
        name = _cstr(b, pos, slen); pos += slen
        if kind == 0:
            a.exports[index] = name

def _symtab_str(b, symbuf, symoff_tbl, idx):
    so = _u32(b, symoff_tbl + idx * 4)
    p = symbuf + so
    ln = _u16(b, p)
    return _cstr(b, p + 2, ln)

def _parse_reloc(b, body, size, a):
    import re
    end = body + size; pos = body
    symcount = _u32(b, pos); pos += 4
    symoff_tbl = pos; pos += symcount * 4
    total = _u32(b, pos); pos += 4
    symbuf = pos; pos += total
    pos = _align(pos, 4)
    gcount = _u32(b, pos); pos += 4
    wsz = 8 if a.is64 else 4
    rx = re.compile(r"aot_func#(\d+)")
    for _g in range(gcount):
        pos = _align(pos, 4)
        name_index = _u32(b, pos); pos += 4
        rcount = _u32(b, pos); pos += 4
        if name_index >= symcount:
            break
        gname = _symtab_str(b, symbuf, symoff_tbl, name_index)
        for _r in range(rcount):
            pos = _align(pos, 4)
            off = _u64(b, pos) if a.is64 else _u32(b, pos); pos += wsz
            pos += wsz                       # addend (skip for xref purposes)
            rtype = _u32(b, pos); pos += 4
            sidx = _u32(b, pos); pos += 4
            if pos > end or sidx >= symcount:
                break
            sym = _symtab_str(b, symbuf, symoff_tbl, sidx)
            m = rx.search(sym)
            a.relocs.append({"group": gname, "off": off, "type": rtype,
                             "sym": sym,
                             "target_idx": int(m.group(1)) if m else None})

# --------------------------- reloc type names ----------------------------- #
def reloc_name(machine, t):
    x86 = {1: "R_X86_64_64", 2: "R_X86_64_PC32", 4: "R_X86_64_PLT32",
           9: "R_X86_64_GOTPCREL", 24: "R_X86_64_PC64",
           41: "R_X86_64_GOTPCRELX", 42: "R_X86_64_REX_GOTPCRELX"}
    a64 = {257: "R_AARCH64_ABS64", 258: "R_AARCH64_ABS32",
           274: "R_AARCH64_ADR_PREL_PG_HI21", 277: "R_AARCH64_ADD_ABS_LO12_NC",
           282: "R_AARCH64_JUMP26", 283: "R_AARCH64_CALL26"}
    rv = {2: "R_RISCV_64", 18: "R_RISCV_CALL", 19: "R_RISCV_CALL_PLT",
          23: "R_RISCV_PCREL_HI20", 24: "R_RISCV_PCREL_LO12_I"}
    return ({0x3e: x86, 0xb7: a64, 0xf3: rv}.get(machine, {})).get(t, "type=%d" % t)

# ------------------------------- summary ---------------------------------- #
def summary(a):
    print("== unaot/AotLoader ==")
    print("version : %d   arch : %s (machine 0x%02x, %s)"
          % (a.version, a.arch, a.machine, "64-bit" if a.is64 else "32-bit"))
    print("TEXT    : file@0x%x  size %d" % (a.text_off, a.text_size))
    print("functions (%d):" % len(a.funcs))
    for f in a.funcs:
        print("  [%2d] text+0x%-6x type=%-3d %s"
              % (f["index"], f["off"], f["type"], a.fname(f["index"])))
    if a.relocs:
        print("relocations (%d):" % len(a.relocs))
        for r in a.relocs[:40]:
            tgt = (" -> %s" % a.fname(r["target_idx"])) if r["target_idx"] is not None else ""
            print("  %-12s off=0x%-6x %-22s %s%s"
                  % (r["group"], r["off"], reloc_name(a.machine, r["type"]), r["sym"], tgt))

# ------------------------------ ghidra apply ------------------------------ #
def _lang_id(a):
    m = {0x3e: "x86:LE:64:default", 0x03: "x86:LE:32:default",
         0xb7: "AARCH64:LE:64:v8A", 0x28: "ARM:LE:32:v7",
         0x08: "MIPS:BE:32:default"}
    if a.machine == 0xf3:
        return "RISCV:LE:64:RV64GC" if a.is64 else "RISCV:LE:32:RV32GC"
    return m.get(a.machine)

def _get_program(a):
    """use currentProgram if present (GUI/import), else create one whose language
    matches the .aot target arch (headless one-shot loading)."""
    try:
        cp = currentProgram  # noqa: F821
    except NameError:
        cp = None
    if cp is not None:
        return cp, None, False
    lid = _lang_id(a)
    if not lid:
        print("[!] no Ghidra language mapping for machine 0x%02x" % a.machine)
        return None, None, False
    from ghidra.program.util import DefaultLanguageService
    from ghidra.program.model.lang import LanguageID
    from ghidra.program.database import ProgramDB
    from java.lang import Object as JObject
    lang = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(lid))
    consumer = JObject()
    prog = ProgramDB("aot_module", lang, lang.getDefaultCompilerSpec(), consumer)
    print("[*] created program with language %s" % lid)
    return prog, consumer, True

def apply_to_program(a, raw, base_off=0x100000):
    from ghidra.program.model.symbol import SourceType, RefType
    from ghidra.program.model.listing import CodeUnit
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor

    program, consumer, created = _get_program(a)
    if program is None:
        return
    mon = TaskMonitor.DUMMY
    print("[*] program language: %s" % program.getLanguageID().getIdAsString())

    tx = program.startTransaction("unaot load")
    ok = False
    try:
        space = program.getAddressFactory().getDefaultAddressSpace()
        text = raw[a.text_off:a.text_off + a.text_size]
        mem = program.getMemory()
        # place aot_text above any existing blocks (imported file, etc.)
        for b in mem.getBlocks():
            end = b.getEnd().getOffset()
            if end + 0x1000 > base_off:
                base_off = (end + 0x100000) & ~0xffff
        base = space.getAddress(base_off)
        if mem.getBlock("aot_text") is None:
            mem.createInitializedBlock("aot_text", base, len(text), 0, mon, False)
        _write_bytes(mem, base, text)
        blk = mem.getBlock("aot_text")
        blk.setRead(True); blk.setWrite(False); blk.setExecute(True)
        print("[*] mapped TEXT (%d bytes) at %s" % (len(text), base))

        st = program.getSymbolTable()
        fm = program.getFunctionManager()
        for f in a.funcs:
            addr = base.add(f["off"]); name = a.fname(f["index"])
            DisassembleCommand(addr, None, True).applyTo(program, mon)
            try:
                st.createLabel(addr, name, SourceType.USER_DEFINED)
            except Exception as e:
                print("    label %s: %s" % (name, e))
            if fm.getFunctionAt(addr) is None:
                CreateFunctionCmd(name, addr, None, SourceType.USER_DEFINED).applyTo(program, mon)
        print("[*] defined %d functions" % fm.getFunctionCount())

        listing = program.getListing(); refm = program.getReferenceManager()
        nref = 0
        for r in a.relocs:
            if r["group"] not in (".text", ".rela.text"):
                continue
            frm = base.add(r["off"])
            listing.setComment(frm, CodeUnit.EOL_COMMENT,
                               "%s -> %s" % (reloc_name(a.machine, r["type"]), r["sym"]))
            if r["target_idx"] is not None:
                for f in a.funcs:
                    if f["index"] == r["target_idx"]:
                        refm.addMemoryReference(frm, base.add(f["off"]),
                                                RefType.UNCONDITIONAL_CALL,
                                                SourceType.USER_DEFINED, 0)
                        nref += 1; break
        print("[*] added %d code cross-references" % nref)
        ok = True
    finally:
        program.endTransaction(tx, ok)

    if created:
        proj = None
        try:
            from ghidra.framework.main import AppInfo
            proj = AppInfo.getActiveProject()
        except Exception:
            pass
        if proj is None:
            try: proj = state.getProject()  # noqa: F821
            except Exception: proj = None
        try:
            if proj is not None:
                proj.getProjectData().getRootFolder().createFile("aot_module", program, mon)
                print("[*] saved program 'aot_module' to project")
            else:
                print("[*] (no active project; program built in-memory only)")
        except Exception as e:
            print("[*] (not saved to project: %s)" % e)
        finally:
            try: program.release(consumer)
            except Exception: pass

def _write_bytes(mem, start, data):
    # setBytes wants a java byte[]; try Jython jarray, then PyGhidra bytes,
    # then a per-byte fallback.
    try:
        import jarray
        arr = jarray.array([(x - 256 if x > 127 else x) for x in data], 'b')
        mem.setBytes(start, arr); return
    except Exception:
        pass
    try:
        mem.setBytes(start, bytes(bytearray(data))); return
    except Exception:
        pass
    for i, x in enumerate(data):
        mem.setByte(start.add(i), (x - 256 if x > 127 else x))

# --------------------------------- glue ----------------------------------- #
def _in_ghidra():
    try:
        currentProgram  # noqa: F821
        return True
    except NameError:
        return False

def _read_file(path):
    with open(path, "rb") as fp:
        return bytearray(fp.read())

def _get_path():
    try:
        args = getScriptArgs()  # noqa: F821
        if args and len(args) >= 1:
            return args[0]
    except Exception:
        pass
    f = askFile("Select WAMR .aot file", "Load")  # noqa: F821
    return f.getAbsolutePath()

def main():
    if _in_ghidra():
        path = _get_path()
        raw = _read_file(path)
        a = parse_aot(raw)
        if not a.ok:
            print("[!] not a WAMR .aot (bad magic): %s" % path); return
        summary(a)
        apply_to_program(a, raw)
    else:
        import sys
        if len(sys.argv) < 2:
            print("usage: python AotLoader.py <file.aot>"); return
        a = parse_aot(_read_file(sys.argv[1]))
        if not a.ok:
            print("[!] not a WAMR .aot (bad magic)"); return
        summary(a)

main()
