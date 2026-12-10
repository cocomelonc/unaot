// WAMR .aot loader / analyzer for Ghidra (native Java GhidraScript; no PyGhidra
// needed). Parses a WAMR AOT container, maps the native TEXT into a memory block,
// names + disassembles functions (EXPORT + FUNCTION), and turns .text relocations
// into cross-references.
//
// Run headless:
//   analyzeHeadless <proj> <name> -import x.aot -loader BinaryLoader \
//       -processor x86:LE:64:default -scriptPath <dir> -postScript AotLoader.java x.aot
// or from the GUI Script Manager (it will ask for the .aot file).
//
//@category WASM.AOT
//@menupath Tools.WAMR.Load AOT
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AotLoader extends GhidraScript {

    static final long AOT_MAGIC = 0x746f6100L;   // "\0aot"

    // ---- parsed state ----
    int version, machine;
    boolean is64 = true;
    String arch = "?";
    int textOff = 0, textSize = 0;
    List<int[]> funcs = new ArrayList<>();        // {index, off, type}
    Map<Integer, String> exports = new HashMap<>();
    List<Object[]> relocs = new ArrayList<>();    // {group, off, type, sym, targetIdx or -1}

    // ---- little-endian readers over a byte[] ----
    int  u8 (byte[] b, int o) { return b[o] & 0xff; }
    int  u16(byte[] b, int o) { return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8); }
    long u32(byte[] b, int o) {
        return (b[o] & 0xffL) | ((b[o + 1] & 0xffL) << 8)
             | ((b[o + 2] & 0xffL) << 16) | ((b[o + 3] & 0xffL) << 24);
    }
    long u64(byte[] b, int o) { return u32(b, o) | (u32(b, o + 4) << 32); }
    int  align(int x, int a)  { return (x + (a - 1)) & ~(a - 1); }

    String cstr(byte[] b, int o, int n) {   // drop trailing NUL counted in len
        int len = n;
        if (len > 0 && b[o + len - 1] == 0) len--;
        return new String(b, o, len);
    }

    String fname(int i) {
        String n = exports.get(i);
        return n != null ? n : ("aot_func_" + i);
    }

    // try FUNCTION layout with `extra` trailing bytes/func; return offsets or null
    long[] tryFuncLayout(byte[] b, int body, int size, int extra) {
        int wsz = is64 ? 8 : 4, entry = wsz + 4 + extra;
        if (entry == 0 || size % entry != 0) return null;
        int fc = size / entry;
        if (fc == 0 || fc > 65535) return null;
        long[] offs = new long[fc];
        long prev = -1;
        for (int i = 0; i < fc; i++) {
            long o = is64 ? u64(b, body + i * 8) : u32(b, body + i * 4);
            if (o >= textSize || o < prev) return null;
            prev = o; offs[i] = o;
        }
        return offs;
    }

    String symtabStr(byte[] b, int symbuf, int symoffTbl, int idx) {
        int so = (int) u32(b, symoffTbl + idx * 4);
        int p = symbuf + so;
        int ln = u16(b, p);
        return cstr(b, p + 2, ln);
    }

    void parse(byte[] b) throws Exception {
        if (b.length < 8 || u32(b, 0) != AOT_MAGIC)
            throw new Exception("not a WAMR .aot (bad magic)");
        version = (int) u32(b, 4);
        int p = 8, funcBody = -1, funcSize = 0, relBody = -1, relSize = 0;
        while (true) {
            p = align(p, 4);
            if (p + 8 > b.length) break;
            int stype = (int) u32(b, p), ssize = (int) u32(b, p + 4), body = p + 8;
            if (ssize < 0 || ssize > b.length - body) break;
            switch (stype) {
                case 0: {                             // TARGET_INFO
                    int binType = u16(b, body);
                    machine = u16(b, body + 6);
                    is64 = (binType & 2) != 0;
                    arch = cstr(b, body + 32, 16);
                    break;
                }
                case 2: textOff = body; textSize = ssize; break;   // TEXT
                case 3: funcBody = body; funcSize = ssize; break;  // FUNCTION
                case 4: parseExport(b, body, ssize); break;        // EXPORT
                case 5: relBody = body; relSize = ssize; break;    // RELOCATION
                default: break;
            }
            p = body + ssize;
        }
        if (funcBody >= 0 && textSize > 0) {
            long[] offs = tryFuncLayout(b, funcBody, funcSize, 0);
            if (offs == null) offs = tryFuncLayout(b, funcBody, funcSize, 8);
            if (offs != null) {
                int wsz = is64 ? 8 : 4, tbase = funcBody + offs.length * wsz;
                for (int i = 0; i < offs.length; i++)
                    funcs.add(new int[]{ i, (int) offs[i], (int) u32(b, tbase + i * 4) });
            }
        }
        if (relBody >= 0) parseReloc(b, relBody, relSize);
    }

    void parseExport(byte[] b, int body, int size) {
        int end = body + size, pos = body;
        long count = u32(b, pos); pos += 4;
        for (long i = 0; i < count; i++) {
            pos = align(pos, 4);
            int index = (int) u32(b, pos); pos += 4;
            int kind = u8(b, pos); pos += 1;
            pos = align(pos, 2);
            int slen = u16(b, pos); pos += 2;
            if (pos + slen > end) break;
            String name = cstr(b, pos, slen); pos += slen;
            if (kind == 0) exports.put(index, name);
        }
    }

    void parseReloc(byte[] b, int body, int size) {
        int end = body + size, pos = body;
        int symcount = (int) u32(b, pos); pos += 4;
        int symoffTbl = pos; pos += symcount * 4;
        int total = (int) u32(b, pos); pos += 4;
        int symbuf = pos; pos += total;
        pos = align(pos, 4);
        int gcount = (int) u32(b, pos); pos += 4;
        int wsz = is64 ? 8 : 4;
        Pattern rx = Pattern.compile("aot_func#(\\d+)");
        for (int g = 0; g < gcount; g++) {
            pos = align(pos, 4);
            int nameIndex = (int) u32(b, pos); pos += 4;
            int rcount = (int) u32(b, pos); pos += 4;
            if (nameIndex >= symcount) break;
            String gname = symtabStr(b, symbuf, symoffTbl, nameIndex);
            for (int r = 0; r < rcount; r++) {
                pos = align(pos, 4);
                long off = is64 ? u64(b, pos) : u32(b, pos); pos += wsz;
                pos += wsz;                          // addend
                int type = (int) u32(b, pos); pos += 4;
                int sidx = (int) u32(b, pos); pos += 4;
                if (pos > end || sidx >= symcount) break;
                String sym = symtabStr(b, symbuf, symoffTbl, sidx);
                Matcher m = rx.matcher(sym);
                int tgt = m.find() ? Integer.parseInt(m.group(1)) : -1;
                relocs.add(new Object[]{ gname, off, type, sym, tgt });
            }
        }
    }

    String relocName(int mach, int t) {
        if (mach == 0x3e) switch (t) {
            case 1: return "R_X86_64_64"; case 2: return "R_X86_64_PC32";
            case 4: return "R_X86_64_PLT32"; case 9: return "R_X86_64_GOTPCREL";
            case 41: return "R_X86_64_GOTPCRELX"; case 42: return "R_X86_64_REX_GOTPCRELX";
        }
        else if (mach == 0xb7) switch (t) {
            case 257: return "R_AARCH64_ABS64"; case 274: return "R_AARCH64_ADR_PREL_PG_HI21";
            case 277: return "R_AARCH64_ADD_ABS_LO12_NC";
            case 282: return "R_AARCH64_JUMP26"; case 283: return "R_AARCH64_CALL26";
        }
        else if (mach == 0xf3) switch (t) {
            case 18: return "R_RISCV_CALL"; case 19: return "R_RISCV_CALL_PLT";
        }
        return "type=" + t;
    }

    @Override
    public void run() throws Exception {
        File f;
        String[] args = getScriptArgs();
        if (args != null && args.length >= 1) f = new File(args[0]);
        else f = askFile("Select WAMR .aot file", "Load");
        byte[] raw = Files.readAllBytes(f.toPath());

        parse(raw);
        println("== AotLoader ==");
        println(String.format("version %d  arch %s (machine 0x%02x, %s)",
                version, arch, machine, is64 ? "64-bit" : "32-bit"));
        println(String.format("TEXT file@0x%x size %d;  %d functions, %d relocs",
                textOff, textSize, funcs.size(), relocs.size()));
        println("program language: " + currentProgram.getLanguageID().getIdAsString());

        // map TEXT into a fresh block
        Memory mem = currentProgram.getMemory();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        // place aot_text above any existing blocks (the imported file, etc.)
        long baseOff = 0x100000L;
        for (MemoryBlock b : mem.getBlocks()) {
            long end = b.getEnd().getOffset();
            if (end + 0x1000L > baseOff) baseOff = (end + 0x100000L) & ~0xffffL;
        }
        Address base = sp.getAddress(baseOff);
        byte[] text = new byte[textSize];
        System.arraycopy(raw, textOff, text, 0, textSize);
        MemoryBlock blk = mem.getBlock("aot_text");
        if (blk == null)
            blk = mem.createInitializedBlock("aot_text", base, textSize, (byte) 0, monitor, false);
        mem.setBytes(base, text);
        blk.setRead(true); blk.setWrite(false); blk.setExecute(true);
        println(String.format("[*] mapped TEXT (%d bytes) at %s", textSize, base));

        // functions
        for (int[] fn : funcs) {
            Address a = base.add(fn[1]);
            String name = fname(fn[0]);
            try {
                createLabel(a, name, true);
                disassemble(a);
                Function existing = getFunctionAt(a);
                if (existing == null) createFunction(a, name);
                else existing.setName(name, SourceType.USER_DEFINED);
            } catch (Exception e) {
                println("    func " + name + " @" + a + ": " + e.getMessage());
            }
        }
        println("[*] defined " + funcs.size() + " functions");

        // .text relocations -> comments + references
        int nref = 0;
        for (Object[] r : relocs) {
            String group = (String) r[0];
            if (!group.equals(".text") && !group.equals(".rela.text")) continue;
            long off = (Long) r[1];
            int type = (Integer) r[2];
            String sym = (String) r[3];
            int tgt = (Integer) r[4];
            Address from = base.add(off);
            setEOLComment(from, relocName(machine, type) + " -> " + sym);
            if (tgt >= 0) {
                for (int[] fn : funcs) {
                    if (fn[0] == tgt) {
                        Address to = base.add(fn[1]);
                        currentProgram.getReferenceManager().addMemoryReference(
                                from, to, RefType.UNCONDITIONAL_CALL,
                                SourceType.USER_DEFINED, 0);
                        nref++;
                        break;
                    }
                }
            }
        }
        println("[*] added " + nref + " code cross-references");
        println("[*] done. see block 'aot_text' at " + base + ".");
    }
}
