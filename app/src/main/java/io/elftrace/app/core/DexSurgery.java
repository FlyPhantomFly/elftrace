package io.elftrace.app.core;

import static com.v7878.dex.DexConstants.ACC_ABSTRACT;
import static com.v7878.dex.DexConstants.ACC_NATIVE;
import static com.v7878.dex.DexConstants.ACC_STATIC;
import static com.v7878.dex.Opcode.ARRAY_PAYLOAD;
import static com.v7878.dex.Opcode.CONST;
import static com.v7878.dex.Opcode.CONST_16;
import static com.v7878.dex.Opcode.CONST_4;
import static com.v7878.dex.Opcode.CONST_HIGH16;
import static com.v7878.dex.Opcode.CONST_STRING;
import static com.v7878.dex.Opcode.CONST_STRING_JUMBO;
import static com.v7878.dex.Opcode.CONST_WIDE;
import static com.v7878.dex.Opcode.CONST_WIDE_16;
import static com.v7878.dex.Opcode.CONST_WIDE_32;
import static com.v7878.dex.Opcode.CONST_WIDE_HIGH16;
import static com.v7878.dex.Opcode.FILL_ARRAY_DATA;
import static com.v7878.dex.Opcode.GOTO;
import static com.v7878.dex.Opcode.GOTO_16;
import static com.v7878.dex.Opcode.GOTO_32;
import static com.v7878.dex.Opcode.IF_EQ;
import static com.v7878.dex.Opcode.IF_EQZ;
import static com.v7878.dex.Opcode.IF_GE;
import static com.v7878.dex.Opcode.IF_GEZ;
import static com.v7878.dex.Opcode.IF_GT;
import static com.v7878.dex.Opcode.IF_GTZ;
import static com.v7878.dex.Opcode.IF_LE;
import static com.v7878.dex.Opcode.IF_LEZ;
import static com.v7878.dex.Opcode.IF_LT;
import static com.v7878.dex.Opcode.IF_LTZ;
import static com.v7878.dex.Opcode.IF_NE;
import static com.v7878.dex.Opcode.IF_NEZ;
import static com.v7878.dex.Opcode.INVOKE_STATIC;
import static com.v7878.dex.Opcode.NOP;
import static com.v7878.dex.Opcode.PACKED_SWITCH;
import static com.v7878.dex.Opcode.PACKED_SWITCH_PAYLOAD;
import static com.v7878.dex.Opcode.RETURN;
import static com.v7878.dex.Opcode.RETURN_OBJECT;
import static com.v7878.dex.Opcode.RETURN_VOID;
import static com.v7878.dex.Opcode.RETURN_WIDE;
import static com.v7878.dex.Opcode.SPARSE_SWITCH;
import static com.v7878.dex.Opcode.SPARSE_SWITCH_PAYLOAD;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.Opcode;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.ExceptionHandler;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.MethodImplementation;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TryBlock;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.ArrayPayload;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionN0t;
import com.v7878.dex.immutable.bytecode.InstructionN1c;
import com.v7878.dex.immutable.bytecode.InstructionN1i;
import com.v7878.dex.immutable.bytecode.InstructionN1l;
import com.v7878.dex.immutable.bytecode.InstructionN1t;
import com.v7878.dex.immutable.bytecode.InstructionN2t;
import com.v7878.dex.immutable.bytecode.InstructionNv5c;
import com.v7878.dex.immutable.bytecode.SwitchElement;
import com.v7878.dex.immutable.bytecode.SwitchPayload;
import com.v7878.dex.immutable.bytecode.iface.BranchOffsetInstruction;
import com.v7878.dex.immutable.bytecode.iface.OneRegisterInstruction;
import com.v7878.dex.immutable.debug.AdvancePC;
import com.v7878.dex.immutable.debug.DebugItem;
import com.v7878.dex.immutable.debug.EndLocal;
import com.v7878.dex.immutable.debug.LineNumber;
import com.v7878.dex.immutable.debug.RestartLocal;
import com.v7878.dex.immutable.debug.SetEpilogueBegin;
import com.v7878.dex.immutable.debug.SetFile;
import com.v7878.dex.immutable.debug.SetPrologueEnd;
import com.v7878.dex.immutable.debug.StartLocal;
import com.v7878.dex.smali.SmaliIO;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableSet;
import java.util.TreeMap;

/**
 * Full DEX surgery with DexFile and Smali: rewrite a DEX unchanged, change a
 * constant to any value (widening the instruction or adding a string when
 * needed), replace a method body from smali, insert a static call at the start
 * or before the returns, and add methods, fields or classes. The app calls this
 * through JNI from the Rust engine; the desktop server keeps the in-place edits.
 */
public final class DexSurgery {
    private DexSurgery() {}

    private static final class Read {
        final DexVersion version;
        final List<ClassDef> classes;
        Read(DexVersion version, List<ClassDef> classes) {
            this.version = version;
            this.classes = classes;
        }
    }

    private static DexVersion versionAt(byte[] data) {
        if (data == null || data.length < 8) return null;
        for (DexVersion v : DexVersion.values()) {
            byte[] magic = v.getMagicArray();
            boolean ok = true;
            for (int i = 0; i < magic.length; i++) {
                if (data[i] != magic[i]) { ok = false; break; }
            }
            if (ok) return v;
        }
        return null;
    }

    private static ReadOptions readOptions(DexVersion version, int api) {
        boolean art = api > 20;
        return ReadOptions.defaultOptions()
                .withTargetApi(api)
                .withTargetForArt(art)
                .withOdexInstructions(true)
                .withExpandedInstructions(api >= 14 && api <= 15)
                .withLambdaInstructions(api >= 24 && api <= 25);
    }

    private static WriteOptions writeOptions(DexVersion version) {
        int api = version.getMinApi();
        boolean art = api > 20;
        return WriteOptions.defaultOptions()
                .withDexVersion(version)
                .withTargetApi(api)
                .withTargetForArt(art)
                .withOdexInstructions(true)
                .withExpandedInstructions(api >= 14 && api <= 15)
                .withLambdaInstructions(api >= 24 && api <= 25);
    }

    private static String reason(RuntimeException e) {
        String msg = e.getMessage() == null ? "" : e.getMessage();
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        String rootMsg = root.getMessage() == null ? "" : root.getMessage();
        if (root != e && !rootMsg.isEmpty() && !msg.contains(rootMsg)) {
            return msg.isEmpty() ? rootMsg : msg + ": " + rootMsg;
        }
        return msg.isEmpty() ? e.getClass().getSimpleName() : msg;
    }

    private static Read read(byte[] image) {
        DexVersion version = versionAt(image);
        if (version == null) throw new IllegalArgumentException("not a DEX file (no dex magic)");
        if (version.isDexContainer()) throw new IllegalArgumentException("DEX 041 container: extract one DEX first");
        if (version.isCompact()) throw new IllegalArgumentException("compact DEX (cdex) is not a normal DEX");
        int min = version.getMinApi();
        int[] ladder;
        if (version == DexVersion.DEX009 || version == DexVersion.DEX013) {
            ladder = new int[]{min};
        } else if (min >= 34) {
            ladder = new int[]{min};
        } else {
            int[] all = {34, 28, 21, 19, min};
            List<Integer> list = new ArrayList<>();
            for (int api : all) {
                if (api >= min && !list.contains(api)) list.add(api);
            }
            ladder = new int[list.size()];
            for (int i = 0; i < ladder.length; i++) ladder[i] = list.get(i);
        }
        String last = "";
        for (int api : ladder) {
            try {
                DexIO.DexReaderCache cache = DexIO.readCache(readOptions(version, api), image, 0, 0, 0);
                List<ClassDef> classes = new ArrayList<>(cache.getClasses());
                for (ClassDef cls : classes) {
                    for (FieldDef f : cls.getFields()) f.getType();
                    for (MethodDef m : cls.getMethods()) {
                        m.getProto();
                        MethodImplementation impl = m.getImplementation();
                        if (impl != null) {
                            impl.getInstructions();
                            impl.getTryBlocks();
                            impl.getDebugItems();
                        }
                    }
                }
                return new Read(version, classes);
            } catch (RuntimeException e) {
                last = "api " + api + ": " + reason(e);
            }
        }
        throw new IllegalArgumentException("cannot read " + version.name() + " (" + last + ")");
    }

    private static Dex writeClasses(List<ClassDef> classes) {
        // Dex.raw keeps the class order the input had.
        return Dex.raw(classes);
    }

    /** Rewrite one DEX unchanged: classes, code, annotations and debug info. */
    public static byte[] rewrite(byte[] image) {
        Read rd = read(image);
        return DexIO.write(writeOptions(rd.version), writeClasses(rd.classes));
    }

    private static String dotted(String name) {
        String t = name.trim();
        if (t.startsWith("L") && t.endsWith(";")) t = t.substring(1, t.length() - 1);
        return t.replace('/', '.');
    }

    private static String descriptor(String name) {
        String t = name.trim();
        if (t.startsWith("L") && t.endsWith(";")) return t;
        return "L" + t.replace('.', '/') + ";";
    }

    private static ClassDef findClass(List<ClassDef> classes, String name, String where) {
        String wanted = dotted(name);
        for (ClassDef cls : classes) {
            if (cls.getType().getName().equals(wanted)) return cls;
        }
        throw new IllegalArgumentException(where + " has no class " + wanted);
    }

    private static MethodDef findMethod(ClassDef cls, String name, String signature, String where) {
        MethodDef found = null;
        for (MethodDef m : cls.getMethods()) {
            if (!m.getName().equals(name)) continue;
            if (signature != null && !signature.isEmpty()
                    && !m.getProto().getDescriptor().equals(signature)) continue;
            if (found != null) {
                throw new IllegalArgumentException(where + ": " + name + " has more than one overload; pass the signature");
            }
            found = m;
        }
        if (found == null) {
            throw new IllegalArgumentException(where + " has no method " + name
                    + (signature == null || signature.isEmpty() ? "" : signature));
        }
        return found;
    }

    private static ClassDef replaceMethod(ClassDef cls, MethodDef replacement) {
        List<MethodDef> methods = new ArrayList<>();
        for (MethodDef m : cls.getMethods()) {
            boolean same = m.getName().equals(replacement.getName())
                    && m.getProto().getDescriptor().equals(replacement.getProto().getDescriptor());
            methods.add(same ? replacement : m);
        }
        return ClassDef.of(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                cls.getInterfaces(), cls.getSourceFile(), cls.getFields(), methods, cls.getAnnotations());
    }

    private static ClassDef replaceField(ClassDef cls, FieldDef replacement) {
        List<FieldDef> fields = new ArrayList<>();
        for (FieldDef f : cls.getFields()) {
            boolean same = f.getName().equals(replacement.getName())
                    && f.getType().getDescriptor().equals(replacement.getType().getDescriptor());
            fields.add(same ? replacement : f);
        }
        return ClassDef.of(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                cls.getInterfaces(), cls.getSourceFile(), fields, cls.getMethods(), cls.getAnnotations());
    }

    private static ClassDef replaceClass(List<ClassDef> classes, int index, ClassDef replacement) {
        classes.set(index, replacement);
        return replacement;
    }

    private static int classIndex(List<ClassDef> classes, String name) {
        String wanted = dotted(name);
        for (int i = 0; i < classes.size(); i++) {
            if (classes.get(i).getType().getName().equals(wanted)) return i;
        }
        throw new IllegalArgumentException("no class " + wanted);
    }

    private static MethodDef withImplementation(MethodDef m, MethodImplementation impl, int flags) {
        return MethodDef.of(m.getName(), m.getReturnType(), m.getParameters(), flags,
                m.getHiddenApiFlags(), impl, m.getAnnotations());
    }

    private static long parseInteger(String text, long min, long max, String what) {
        String t = text == null ? "" : text.trim();
        if (t.isEmpty()) throw new IllegalArgumentException("say what " + what + " to use");
        if (t.equals("true")) return 1;
        if (t.equals("false")) return 0;
        boolean hex = t.startsWith("0x") || t.startsWith("0X")
                || t.startsWith("-0x") || t.startsWith("-0X") || t.startsWith("+0x") || t.startsWith("+0X");
        try {
            BigInteger v;
            if (hex) {
                boolean neg = t.startsWith("-");
                String body = t.replaceFirst("^[+-]?0[xX]", "");
                v = new BigInteger(body, 16);
                if (neg) v = v.negate();
            } else {
                v = new BigInteger(t, 10);
            }
            if (v.compareTo(BigInteger.valueOf(min)) < 0 || v.compareTo(BigInteger.valueOf(max)) > 0) {
                throw new IllegalArgumentException(t + " does not fit " + what + ": " + min + " to " + max);
            }
            return v.longValue();
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("'" + text + "' is not a number: write 1, -1, 0x7f, true or false");
        }
    }

    private static int shiftOf(int units) { return units; }

    private static int instructionOffset(Instruction insn, int current) { return current; }

    private interface InsnTransform {
        List<Instruction> before(Instruction insn);
        Instruction replace(Instruction insn);
    }

    private static final InsnTransform KEEP = new InsnTransform() {
        public List<Instruction> before(Instruction insn) { return Collections.emptyList(); }
        public Instruction replace(Instruction insn) { return null; }
    };

    private static Integer label(int offset) { return Integer.valueOf(offset); }

    private static Integer debugLabel(int offset, com.v7878.collections.IntSet positions, int after) {
        int index = positions.indexOf(offset);
        if (index < 0) index = ~index - 1;
        if (index >= positions.size()) return label(after);
        return label(positions.at(index));
    }

    private static void copyTryBlocks(CodeBuilder ib, Iterable<TryBlock> blocks) {
        for (TryBlock block : blocks) {
            int start = block.getStartAddress();
            int end = block.getEndAddress();
            for (ExceptionHandler handler : block.getHandlers()) {
                ib.try_catch(label(start), label(end), handler.getExceptionType(), label(handler.getAddress()));
            }
            Integer catchAll = block.getCatchAllAddress();
            if (catchAll != null) ib.try_catch_all(label(start), label(end), label(catchAll));
        }
    }

    private static void copyDebugItems(CodeBuilder ib, Iterable<DebugItem> items,
                                       com.v7878.collections.IntSet positions, int after) {
        int offset = 0;
        for (DebugItem debug : items) {
            if (debug instanceof AdvancePC item) {
                offset += item.getAddrDiff();
            } else if (debug instanceof LineNumber item) {
                ib.line(debugLabel(offset, positions, after), item.getLine());
            } else if (debug instanceof SetFile item) {
                ib.source(debugLabel(offset, positions, after), item.getName());
            } else if (debug instanceof StartLocal item) {
                ib.local(debugLabel(offset, positions, after), item.getRegister(), item.getName(),
                        item.getType(), item.getSignature());
            } else if (debug instanceof RestartLocal item) {
                ib.restart_local(debugLabel(offset, positions, after), item.getRegister());
            } else if (debug instanceof EndLocal item) {
                ib.end_local(debugLabel(offset, positions, after), item.getRegister());
            } else if (debug instanceof SetPrologueEnd) {
                ib.prologue(debugLabel(offset, positions, after));
            } else if (debug instanceof SetEpilogueBegin) {
                ib.epilogue(debugLabel(offset, positions, after));
            }
        }
    }

    private static int branchOffset(Instruction insn) {
        if (insn instanceof BranchOffsetInstruction i) return i.getBranchOffset();
        throw new IllegalStateException("not a branch instruction: " + insn);
    }

    private static void copyInstruction(CodeBuilder ib, int offset, Instruction insn,
                                        java.util.function.IntFunction<Instruction> codeMap) {
        Opcode op = insn.getOpcode();
        if (op == CONST_STRING || op == CONST_STRING_JUMBO) {
            // The writer widens to const-string/jumbo if the string table needs it.
            ib.raw(insn);
        } else if (op == GOTO || op == GOTO_16 || op == GOTO_32) {
            ib.goto_(label(offset + branchOffset(insn)));
        } else if (op == PACKED_SWITCH) {
            InstructionN1t tmp = (InstructionN1t) insn;
            SwitchPayload payload = (SwitchPayload) codeMap.apply(offset + tmp.getBranchOffset());
            TreeMap<Integer, Integer> branches = new TreeMap<>();
            for (SwitchElement entry : payload.getSwitchElements()) {
                branches.put(entry.getKey(), label(offset + entry.getOffset()));
            }
            ib.switch_(tmp.getRegister1(), branches);
        } else if (op == SPARSE_SWITCH) {
            InstructionN1t tmp = (InstructionN1t) insn;
            SwitchPayload payload = (SwitchPayload) codeMap.apply(offset + tmp.getBranchOffset());
            TreeMap<Integer, Integer> branches = new TreeMap<>();
            for (SwitchElement entry : payload.getSwitchElements()) {
                branches.put(entry.getKey(), label(offset + entry.getOffset()));
            }
            ib.switch_(tmp.getRegister1(), branches);
        } else if (op == FILL_ARRAY_DATA) {
            InstructionN1t tmp = (InstructionN1t) insn;
            ArrayPayload payload = (ArrayPayload) codeMap.apply(offset + tmp.getBranchOffset());
            ib.fill_array_data(tmp.getRegister1(), payload.getElementWidth(), payload.getArrayElements());
        } else if (op == IF_EQ || op == IF_NE || op == IF_LT || op == IF_GE || op == IF_GT || op == IF_LE) {
            InstructionN2t tmp = (InstructionN2t) insn;
            CodeBuilder.Test test;
            if (op == IF_EQ) test = CodeBuilder.Test.EQ;
            else if (op == IF_NE) test = CodeBuilder.Test.NE;
            else if (op == IF_LT) test = CodeBuilder.Test.LT;
            else if (op == IF_GE) test = CodeBuilder.Test.GE;
            else if (op == IF_GT) test = CodeBuilder.Test.GT;
            else test = CodeBuilder.Test.LE;
            ib.if_test(test, tmp.getRegister1(), tmp.getRegister2(), label(offset + tmp.getBranchOffset()));
        } else if (op == IF_EQZ || op == IF_NEZ || op == IF_LTZ || op == IF_GEZ || op == IF_GTZ || op == IF_LEZ) {
            InstructionN1t tmp = (InstructionN1t) insn;
            CodeBuilder.Test test;
            if (op == IF_EQZ) test = CodeBuilder.Test.EQ;
            else if (op == IF_NEZ) test = CodeBuilder.Test.NE;
            else if (op == IF_LTZ) test = CodeBuilder.Test.LT;
            else if (op == IF_GEZ) test = CodeBuilder.Test.GE;
            else if (op == IF_GTZ) test = CodeBuilder.Test.GT;
            else test = CodeBuilder.Test.LE;
            ib.if_testz(test, tmp.getRegister1(), label(offset + tmp.getBranchOffset()));
        } else if (op == NOP || op == PACKED_SWITCH_PAYLOAD || op == SPARSE_SWITCH_PAYLOAD || op == ARRAY_PAYLOAD) {
            // payload instructions are emitted by the switch/fill above
        } else {
            ib.raw(insn);
        }
    }

    private static MethodImplementation rebuild(MethodImplementation impl, InsnTransform transform) {
        int count = impl.getInstructions().size();
        int[] offsets = new int[count];
        int offset = 0;
        for (int i = 0; i < count; i++) {
            offsets[i] = offset;
            offset += impl.getInstructions().get(i).getUnitCount();
        }
        int total = offset;
        int[] oldToIndex = new int[total + 1];
        Arrays.fill(oldToIndex, -1);
        for (int i = 0; i < count; i++) oldToIndex[offsets[i]] = i;
        com.v7878.collections.IntMap<Instruction> codeMap = new com.v7878.collections.IntMap<>();
        for (int i = 0; i < count; i++) codeMap.append(offsets[i], impl.getInstructions().get(i));
        return CodeBuilder.build(impl.getRegisterCount(), ib -> {
            for (int i = 0; i < count; i++) {
                int at = offsets[i];
                Instruction old = impl.getInstructions().get(i);
                ib.label(label(at));
                for (Instruction extra : transform.before(old)) ib.raw(extra);
                Instruction replacement = transform.replace(old);
                if (replacement == null) copyInstruction(ib, at, old, codeMap::get);
                else ib.raw(replacement);
            }
            ib.label(label(total));
            copyTryBlocks(ib, impl.getTryBlocks());
            if (impl.getDebugItems() != null && !impl.getDebugItems().isEmpty()) {
                com.v7878.collections.IntSet positions = new com.v7878.collections.IntSet();
                for (int off : offsets) positions.add(off);
                positions.add(total);
                copyDebugItems(ib, impl.getDebugItems(), positions, total);
            }
        });
    }

    private static int offsetOfInstruction(MethodImplementation impl, int wanted) {
        int offset = 0;
        for (int i = 0; i < impl.getInstructions().size(); i++) {
            if (offset == wanted) return i;
            offset += impl.getInstructions().get(i).getUnitCount();
        }
        if (offset == wanted) return -1;
        throw new IllegalArgumentException(String.format("no instruction starts at %#06x", wanted));
    }

    private static int findInstructionOffset(MethodImplementation impl, int index) {
        int offset = 0;
        for (int i = 0; i < index; i++) offset += impl.getInstructions().get(i).getUnitCount();
        return offset;
    }

    private static Instruction const32(int reg, int bits) {
        if (reg <= 15 && bits >= -8 && bits <= 7) return InstructionN1i.of(CONST_4, reg, bits);
        if (bits >= -32768 && bits <= 32767) return InstructionN1i.of(CONST_16, reg, bits);
        if ((bits & 0xffff) == 0) return InstructionN1i.of(CONST_HIGH16, reg, bits);
        return InstructionN1i.of(CONST, reg, bits);
    }

    private static Instruction const64(int reg, long bits) {
        if (bits >= -32768 && bits <= 32767) return InstructionN1i.of(CONST_WIDE_16, reg, (int) bits);
        if (bits >= Integer.MIN_VALUE && bits <= Integer.MAX_VALUE) return InstructionN1i.of(CONST_WIDE_32, reg, (int) bits);
        if ((bits & 0xffffffffffffL) == 0) return InstructionN1l.of(CONST_WIDE_HIGH16, reg, bits);
        return InstructionN1l.of(CONST_WIDE, reg, bits);
    }

    private static int registerOf(Instruction insn) {
        if (insn instanceof InstructionN1c i) return i.getRegister1();
        if (insn instanceof InstructionN1i i) return i.getRegister1();
        if (insn instanceof InstructionN1l i) return i.getRegister1();
        throw new IllegalArgumentException("the instruction does not load a constant: " + insn);
    }

    private static MethodDef changeConstant(MethodDef method, int at, String value) {
        MethodImplementation impl = method.getImplementation();
        if (impl == null) throw new IllegalArgumentException("the method has no bytecode to change");
        int index = offsetOfInstruction(impl, at);
        if (index < 0) throw new IllegalArgumentException("the offset is at the end of the method");
        Instruction old = impl.getInstructions().get(index);
        Opcode op = old.getOpcode();
        int reg = registerOf(old);
        Instruction replacement;
        if (op == CONST_STRING || op == CONST_STRING_JUMBO) {
            replacement = InstructionN1c.of(CONST_STRING, reg, value == null ? "" : value);
        } else if (op == CONST_4 || op == CONST_16 || op == CONST_HIGH16 || op == CONST) {
            long v = parseInteger(value, Integer.MIN_VALUE, 0xffffffffL, "a 32-bit constant");
            replacement = const32(reg, (int) v);
        } else if (op == CONST_WIDE_16 || op == CONST_WIDE_32 || op == CONST_WIDE_HIGH16 || op == CONST_WIDE) {
            BigInteger parsed;
            String t = value == null ? "" : value.trim();
            if (t.isEmpty()) throw new IllegalArgumentException("say what number to load");
            try {
                boolean neg = t.startsWith("-");
                boolean hex = t.toLowerCase(Locale.ROOT).startsWith("0x") || t.toLowerCase(Locale.ROOT).startsWith("-0x") || t.toLowerCase(Locale.ROOT).startsWith("+0x");
                String body = t.replaceFirst("^[+-]?0[xX]", "");
                parsed = new BigInteger(body, hex ? 16 : 10);
                if (neg) parsed = parsed.negate();
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("'" + value + "' is not a 64-bit number");
            }
            BigInteger lo = BigInteger.valueOf(Long.MIN_VALUE);
            BigInteger hi = new BigInteger("ffffffffffffffff", 16);
            if (parsed.compareTo(lo) < 0 || parsed.compareTo(hi) > 0) {
                throw new IllegalArgumentException(value + " does not fit a 64-bit constant");
            }
            replacement = const64(reg, parsed.longValue());
        } else {
            throw new IllegalArgumentException(String.format("the instruction at %#06x does not load a constant: %s", at, old));
        }
        Instruction finalReplacement = replacement;
        MethodImplementation rebuilt = rebuild(impl, new InsnTransform() {
            public List<Instruction> before(Instruction insn) { return Collections.emptyList(); }
            public Instruction replace(Instruction insn) {
                return insn == old ? finalReplacement : null;
            }
        });
        return withImplementation(method, rebuilt, method.getAccessFlags());
    }

    private static MethodDef flipBranch(MethodDef method, int at) {
        MethodImplementation impl = method.getImplementation();
        if (impl == null) throw new IllegalArgumentException("the method has no bytecode to change");
        int index = offsetOfInstruction(impl, at);
        if (index < 0) throw new IllegalArgumentException("the offset is at the end of the method");
        Instruction old = impl.getInstructions().get(index);
        Opcode op = old.getOpcode();
        Opcode flipped;
        Instruction replacement;
        if (op == IF_EQ) flipped = IF_NE; else if (op == IF_NE) flipped = IF_EQ;
        else if (op == IF_LT) flipped = IF_GE; else if (op == IF_GE) flipped = IF_LT;
        else if (op == IF_GT) flipped = IF_LE; else if (op == IF_LE) flipped = IF_GT;
        else if (op == IF_EQZ) flipped = IF_NEZ; else if (op == IF_NEZ) flipped = IF_EQZ;
        else if (op == IF_LTZ) flipped = IF_GEZ; else if (op == IF_GEZ) flipped = IF_LTZ;
        else if (op == IF_GTZ) flipped = IF_LEZ; else if (op == IF_LEZ) flipped = IF_GTZ;
        else throw new IllegalArgumentException(String.format("the instruction at %#06x is not an if", at));
        if (old instanceof InstructionN2t i) {
            replacement = InstructionN2t.of(flipped, i.getRegister1(), i.getRegister2(), i.getBranchOffset());
        } else {
            InstructionN1t i = (InstructionN1t) old;
            replacement = InstructionN1t.of(flipped, i.getRegister1(), i.getBranchOffset());
        }
        MethodImplementation rebuilt = rebuild(impl, new InsnTransform() {
            public List<Instruction> before(Instruction insn) { return Collections.emptyList(); }
            public Instruction replace(Instruction insn) { return insn == old ? replacement : null; }
        });
        return withImplementation(method, rebuilt, method.getAccessFlags());
    }

    private static String stripLeadingComments(String text) {
        String rest = text == null ? "" : text;
        while (true) {
            String trimmed = rest.stripLeading();
            if (!trimmed.startsWith("#")) return trimmed;
            int nl = trimmed.indexOf('\n');
            if (nl < 0) return "";
            rest = trimmed.substring(nl + 1);
        }
    }

    private static MethodDef replaceBody(MethodDef method, String smali) {
        String body = stripLeadingComments(smali);
        if (body.isEmpty()) throw new IllegalArgumentException("the replacement body is empty");
        try {
            MethodDef parsed;
            if (body.startsWith(".method ")) {
                parsed = SmaliIO.parseMethod(body);
                if (!parsed.getName().equals(method.getName())
                        || !parsed.getProto().getDescriptor().equals(method.getProto().getDescriptor())) {
                    throw new IllegalArgumentException("the .method header is " + parsed.getName()
                            + parsed.getProto().getDescriptor() + " but this method is "
                            + method.getName() + method.getProto().getDescriptor());
                }
            } else {
                String frame = ".method public "
                        + ((method.getAccessFlags() & ACC_STATIC) != 0 ? "static " : "")
                        + "synthetic " + method.getName() + method.getProto().getDescriptor() + "\n"
                        + body + "\n.end method";
                parsed = SmaliIO.parseMethod(frame);
            }
            MethodImplementation impl = parsed.getImplementation();
            if (impl == null) throw new IllegalArgumentException("the smali has no method body");
            int flags = method.getAccessFlags() & ~(ACC_NATIVE | ACC_ABSTRACT);
            return withImplementation(method, impl, flags);
        } catch (RuntimeException e) {
            if (e instanceof IllegalArgumentException) throw e;
            throw new IllegalArgumentException("smali parse failed for " + method.getName()
                    + method.getProto().getDescriptor() + ": " + reason(e));
        }
    }

    private static MethodId parseCallTarget(String text) {
        String t = text == null ? "" : text.trim();
        int arrow = t.indexOf("->");
        if (arrow <= 0) throw new IllegalArgumentException("a call target looks like Lcom/example/Hook;->log()V");
        String cls = t.substring(0, arrow).trim();
        String rest = t.substring(arrow + 2).trim();
        int paren = rest.indexOf('(');
        if (paren <= 0) throw new IllegalArgumentException("a call target needs a method descriptor");
        String name = rest.substring(0, paren).trim();
        String desc = rest.substring(paren).trim();
        if (!desc.equals("()V")) {
            throw new IllegalArgumentException("only a static call with no arguments and void result can be inserted: " + desc);
        }
        return MethodId.of(TypeId.of(descriptor(cls)), name, ProtoId.of(desc));
    }

    private static void checkCallTargetStatic(List<ClassDef> classes, MethodId target) {
        for (ClassDef cls : classes) {
            if (cls.getType().getName().equals(target.getDeclaringClass().getName())) {
                for (MethodDef m : cls.getMethods()) {
                    if (m.getName().equals(target.getName())
                            && m.getProto().getDescriptor().equals(target.getProto().getDescriptor())) {
                        if ((m.getAccessFlags() & ACC_STATIC) == 0) {
                            throw new IllegalArgumentException("call target " + target + " is not static");
                        }
                        return;
                    }
                }
            }
        }
        // External target (for example a framework method) is allowed; there is nothing to check.
    }

    private static MethodDef insertCall(MethodDef method, String position, String targetText, List<ClassDef> classes) {
        MethodImplementation impl = method.getImplementation();
        if (impl == null) throw new IllegalArgumentException("the method has no bytecode; only a method with code can get a call");
        if (method.getName().equals("<init>")) {
            throw new IllegalArgumentException("a constructor cannot get a call before its parent constructor runs");
        }
        String pos = position == null ? "" : position.trim().toLowerCase(Locale.ROOT);
        if (!pos.equals("start") && !pos.equals("returns")) {
            throw new IllegalArgumentException("position must be 'start' or 'returns'");
        }
        MethodId target = parseCallTarget(targetText);
        if (target.getName().equals("<init>") || target.getName().equals("<clinit>")) {
            throw new IllegalArgumentException("insert a call to a normal method, not a constructor");
        }
        checkCallTargetStatic(classes, target);
        Instruction invoke = InstructionNv5c.of(INVOKE_STATIC, 0, 0, 0, 0, 0, 0, target);
        boolean atStart = pos.equals("start");
        boolean[] inserted = {false};
        MethodImplementation rebuilt = rebuild(impl, new InsnTransform() {
            public List<Instruction> before(Instruction insn) {
                Opcode op = insn.getOpcode();
                boolean isReturn = op == RETURN_VOID || op == RETURN || op == RETURN_WIDE || op == RETURN_OBJECT;
                if ((atStart && !inserted[0]) || (!atStart && isReturn)) {
                    inserted[0] = true;
                    return Collections.singletonList(invoke);
                }
                return Collections.emptyList();
            }
            public Instruction replace(Instruction insn) { return null; }
        });
        if (!inserted[0]) {
            if (atStart) throw new IllegalArgumentException("the method has no instructions");
            throw new IllegalArgumentException("the method has no return; insert the call at the start instead");
        }
        return withImplementation(method, rebuilt, method.getAccessFlags());
    }

    private static MethodDef returnConstant(MethodDef method, String valueText) {
        if (method.getName().equals("<init>")) {
            throw new IllegalArgumentException("a constructor has to call its parent's constructor before it returns");
        }
        if ((method.getAccessFlags() & ACC_ABSTRACT) != 0) {
            throw new IllegalArgumentException("the method is abstract; replace the body in the class that implements it");
        }
        if ((method.getAccessFlags() & ACC_NATIVE) != 0 || method.getImplementation() == null) {
            throw new IllegalArgumentException("the method has no bytecode to change");
        }
        String ret = method.getReturnType().getDescriptor();
        String value = valueText == null ? "" : valueText.trim();
        // The parameter registers stay at the top; put the local below them and
        // keep the count at least their size, or DexFile refuses the method.
        int input = method.countFullInputRegisters();
        int local = ret.equals("V") ? 0 : (ret.equals("J") || ret.equals("D") ? 2 : 1);
        int regs = input + local;
        MethodImplementation impl = CodeBuilder.build(regs, ib -> {
            if (ret.equals("V")) {
                if (!value.isEmpty() && !value.equals("null")) {
                    throw new IllegalArgumentException("a void method returns no value");
                }
                ib.return_void();
            } else if (ret.equals("Z")) {
                long v = parseInteger(value, 0, 1, "a boolean");
                if (!value.equals("0") && !value.equals("1") && !value.equals("true") && !value.equals("false")) {
                    throw new IllegalArgumentException("a boolean method returns true or false");
                }
                ib.const_(0, (int) v).return_(0);
            } else if (ret.equals("B")) {
                ib.const_(0, (int) parseInteger(value, Byte.MIN_VALUE, Byte.MAX_VALUE, "a byte")).return_(0);
            } else if (ret.equals("S")) {
                ib.const_(0, (int) parseInteger(value, Short.MIN_VALUE, Short.MAX_VALUE, "a short")).return_(0);
            } else if (ret.equals("C")) {
                ib.const_(0, (int) parseInteger(value, 0, 65535, "a char")).return_(0);
            } else if (ret.equals("I")) {
                ib.const_(0, (int) parseInteger(value, Integer.MIN_VALUE, Integer.MAX_VALUE, "an int")).return_(0);
            } else if (ret.equals("J")) {
                String t = value;
                BigInteger parsed;
                try {
                    boolean neg = t.startsWith("-");
                    boolean hex = t.toLowerCase(Locale.ROOT).startsWith("0x") || t.toLowerCase(Locale.ROOT).startsWith("-0x");
                    parsed = new BigInteger(t.replaceFirst("^[+-]?0[xX]", ""), hex ? 16 : 10);
                    if (neg) parsed = parsed.negate();
                } catch (RuntimeException e) {
                    throw new IllegalArgumentException("'" + valueText + "' is not a number");
                }
                if (parsed.compareTo(BigInteger.valueOf(Long.MIN_VALUE)) < 0
                        || parsed.compareTo(new BigInteger("ffffffffffffffff", 16)) > 0) {
                    throw new IllegalArgumentException(valueText + " does not fit a long");
                }
                ib.const_wide(0, parsed.longValue()).return_wide(0);
            } else if (ret.equals("F")) {
                float f;
                try { f = Float.parseFloat(value); } catch (RuntimeException e) {
                    throw new IllegalArgumentException("'" + valueText + "' is not a float");
                }
                ib.const_(0, Float.floatToRawIntBits(f)).return_(0);
            } else if (ret.equals("D")) {
                double d;
                try { d = Double.parseDouble(value); } catch (RuntimeException e) {
                    throw new IllegalArgumentException("'" + valueText + "' is not a double");
                }
                ib.const_wide(0, Double.doubleToRawLongBits(d)).return_wide(0);
            } else if (value.isEmpty() || value.equals("null")) {
                ib.const_(0, 0).return_object(0);
            } else if (ret.equals("Ljava/lang/String;") || ret.equals("Ljava/lang/CharSequence;")
                    || ret.equals("Ljava/lang/Object;")) {
                ib.const_string(0, value).return_object(0);
            } else {
                throw new IllegalArgumentException("a method returning " + ret + " can only be made to return null"
                        + (ret.equals("Ljava/lang/String;") ? " or a string" : ""));
            }
        });
        int flags = (method.getAccessFlags() & ~(ACC_NATIVE | ACC_ABSTRACT));
        return withImplementation(method, impl, flags);
    }

    private static ClassDef addMethodToClass(ClassDef cls, String smali) {
        MethodDef parsed;
        try {
            parsed = SmaliIO.parseMethod(stripLeadingComments(smali));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("add method smali parse failed: " + reason(e));
        }
        String sig = parsed.getName() + parsed.getProto().getDescriptor();
        for (MethodDef m : cls.getMethods()) {
            if (m.getName().equals(parsed.getName())
                    && m.getProto().getDescriptor().equals(parsed.getProto().getDescriptor())) {
                throw new IllegalArgumentException("class " + cls.getType().getName()
                        + " already has method " + sig + "; use body to replace it");
            }
        }
        List<MethodDef> methods = new ArrayList<>();
        for (MethodDef m : cls.getMethods()) methods.add(m);
        methods.add(parsed);
        return ClassDef.of(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                cls.getInterfaces(), cls.getSourceFile(), cls.getFields(), methods, cls.getAnnotations());
    }

    private static ClassDef addFieldToClass(ClassDef cls, String smali) {
        FieldDef parsed;
        try {
            parsed = SmaliIO.parseField(stripLeadingComments(smali));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("add field smali parse failed: " + reason(e));
        }
        for (FieldDef f : cls.getFields()) {
            if (f.getName().equals(parsed.getName())
                    && f.getType().getDescriptor().equals(parsed.getType().getDescriptor())) {
                throw new IllegalArgumentException("class " + cls.getType().getName()
                        + " already has field " + parsed.getName() + ":" + parsed.getType().getDescriptor());
            }
        }
        List<FieldDef> fields = new ArrayList<>();
        for (FieldDef f : cls.getFields()) fields.add(f);
        fields.add(parsed);
        return ClassDef.of(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                cls.getInterfaces(), cls.getSourceFile(), fields, cls.getMethods(), cls.getAnnotations());
    }

    private static void applyEdit(List<ClassDef> classes, JsonObject edit) {
        String kind = str(edit, "kind", "");
        String clsName = str(edit, "class", "");
        String methodName = str(edit, "method", "");
        String signature = str(edit, "signature", "");
        String where = clsName.isEmpty() ? "DEX" : clsName;
        switch (kind) {
            case "return", "body", "call", "constant", "branch" -> {
                int index = classIndex(classes, clsName);
                ClassDef cls = classes.get(index);
                MethodDef method = findMethod(cls, methodName, signature, where);
                MethodDef changed;
                switch (kind) {
                    case "return" -> changed = returnConstant(method, str(edit, "value", ""));
                    case "body" -> changed = replaceBody(method, str(edit, "smali", str(edit, "value", "")));
                    case "call" -> changed = insertCall(method, str(edit, "position", ""),
                            str(edit, "target", ""), classes);
                    case "constant" -> changed = changeConstant(method, number(edit, "at"),
                            str(edit, "value", ""));
                    case "branch" -> changed = flipBranch(method, number(edit, "at"));
                    default -> throw new IllegalStateException();
                }
                replaceClass(classes, index, replaceMethod(cls, changed));
            }
            case "add_method" -> {
                int index = classIndex(classes, clsName);
                replaceClass(classes, index, addMethodToClass(classes.get(index),
                        str(edit, "smali", str(edit, "value", ""))));
            }
            case "add_field" -> {
                int index = classIndex(classes, clsName);
                replaceClass(classes, index, addFieldToClass(classes.get(index),
                        str(edit, "smali", str(edit, "value", ""))));
            }
            case "add_class" -> {
                ClassDef parsed;
                try {
                    parsed = SmaliIO.parseClass(stripLeadingComments(
                            str(edit, "smali", str(edit, "value", ""))));
                } catch (RuntimeException e) {
                    throw new IllegalArgumentException("add class smali parse failed: " + reason(e));
                }
                for (ClassDef existing : classes) {
                    if (existing.getType().getName().equals(parsed.getType().getName())) {
                        throw new IllegalArgumentException("the DEX already has class " + parsed.getType().getName());
                    }
                }
                classes.add(parsed);
            }
            default -> throw new IllegalArgumentException("unknown kind '" + kind
                    + "': use return, constant, branch, body, call, add_method, add_field or add_class");
        }
    }

    private static String str(JsonObject o, String key, String fallback) {
        JsonElement e = o.get(key);
        if (e == null || e.isJsonNull()) return fallback;
        if (e.isJsonPrimitive()) return e.getAsString();
        return fallback;
    }

    private static int number(JsonObject o, String key) {
        JsonElement e = o.get(key);
        if (e == null || e.isJsonNull()) throw new IllegalArgumentException("'" + key + "' is needed");
        try { return Integer.decode(e.getAsString()); }
        catch (RuntimeException ex) { throw new IllegalArgumentException("'" + key + "' must be an offset number"); }
    }

    private static List<JsonObject> parseEdits(String json) {
        JsonElement root = JsonParser.parseString(json);
        JsonArray array = root.isJsonArray() ? root.getAsJsonArray() : new JsonArray();
        if (root.isJsonObject()) array.add(root);
        List<JsonObject> edits = new ArrayList<>();
        for (JsonElement e : array) {
            if (!e.isJsonObject()) throw new IllegalArgumentException("every edit must be a JSON object");
            edits.add(e.getAsJsonObject());
        }
        return edits;
    }

    private static byte[][] writeOrSplit(List<ClassDef> classes, DexVersion version) {
        WriteOptions opts = writeOptions(version);
        try {
            return new byte[][]{DexIO.write(opts, writeClasses(classes))};
        } catch (RuntimeException e) {
            String msg = reason(e);
            if (!msg.contains("should not exceed limit") && !msg.contains("limit(")) throw e;
            List<Dex> parts = DexIO.balanceAll(opts, classes);
            byte[][] out = new byte[parts.size()][];
            for (int i = 0; i < parts.size(); i++) out[i] = DexIO.write(opts, parts.get(i));
            return out;
        }
    }

    /** Apply a JSON array of edits to one DEX; returns one part or several when a 64K table is full. */
    public static byte[][] apply(byte[] image, String editsJson) {
        Read rd = read(image);
        List<ClassDef> classes = new ArrayList<>(rd.classes);
        for (JsonObject edit : parseEdits(editsJson)) {
            applyEdit(classes, edit);
        }
        return writeOrSplit(classes, rd.version);
    }

    private static List<String> methodLines(List<ClassDef> classes, String clsName, String methodName, String signature) {
        List<String> lines = new ArrayList<>();
        for (ClassDef cls : classes) {
            if (!cls.getType().getName().equals(dotted(clsName))) continue;
            for (MethodDef m : cls.getMethods()) {
                if (!m.getName().equals(methodName)) continue;
                if (signature != null && !signature.isEmpty()
                        && !m.getProto().getDescriptor().equals(signature)) continue;
                MethodImplementation impl = m.getImplementation();
                if (impl == null) { lines.add("<no bytecode>"); break; }
                int offset = 0;
                for (Instruction insn : impl.getInstructions()) {
                    Opcode op = insn.getOpcode();
                    if (op != PACKED_SWITCH_PAYLOAD && op != SPARSE_SWITCH_PAYLOAD && op != ARRAY_PAYLOAD) {
                        if (lines.size() < 200) lines.add(String.format("%04x  %s", offset, insn));
                    }
                    offset += insn.getUnitCount();
                }
                break;
            }
            break;
        }
        return lines;
    }

    private static List<String> classLines(List<ClassDef> classes, String clsName) {
        List<String> lines = new ArrayList<>();
        ClassDef found = null;
        for (ClassDef cls : classes) {
            if (cls.getType().getName().equals(dotted(clsName))) { found = cls; break; }
        }
        if (found == null) return lines;
        for (FieldDef f : found.getFields()) {
            if (lines.size() < 200) lines.add("field " + f.getName() + ":" + f.getType().getDescriptor());
        }
        for (MethodDef m : found.getMethods()) {
            if (lines.size() < 200) lines.add("method " + m.getName() + m.getProto().getDescriptor());
        }
        return lines;
    }

    /** What one edit changes, as offset and before/after instruction lines (JSON). */
    public static String preview(byte[] image, String editJson) {
        JsonObject edit = JsonParser.parseString(editJson).getAsJsonObject();
        String kind = str(edit, "kind", "");
        Read original = read(image);
        JsonArray input = new JsonArray();
        input.add(edit);
        byte[][] afterParts = apply(image, input.toString());
        List<ClassDef> afterClasses = new ArrayList<>();
        for (byte[] part : afterParts) afterClasses.addAll(read(part).classes);
        Read after = new Read(original.version, afterClasses);
        int offset = 0;
        List<String> before;
        List<String> afterLines;
        String clsName = str(edit, "class", "");
        String methodName = str(edit, "method", "");
        String signature = str(edit, "signature", "");
        if (kind.equals("branch") || kind.equals("constant")) offset = number(edit, "at");
        if (kind.equals("add_class")) {
            String added = clsName;
            try {
                added = SmaliIO.parseClass(stripLeadingComments(str(edit, "smali", str(edit, "value", ""))))
                        .getType().getName();
            } catch (RuntimeException ignored) {
                // apply() above has already reported a parse error.
            }
            before = classLines(original.classes, added);
            afterLines = classLines(after.classes, added);
        } else if (kind.equals("add_field") || kind.equals("add_method")) {
            before = classLines(original.classes, clsName);
            afterLines = classLines(after.classes, clsName);
        } else {
            before = methodLines(original.classes, clsName, methodName, signature);
            afterLines = methodLines(after.classes, clsName, methodName, signature);
        }
        JsonObject out = new JsonObject();
        out.addProperty("offset", offset);
        JsonArray b = new JsonArray();
        for (String line : before) b.add(line);
        JsonArray a = new JsonArray();
        for (String line : afterLines) a.add(line);
        out.add("before", b);
        out.add("after", a);
        return out.toString();
    }

    /** Smali of one method, for the body editor. */
    public static String methodSmali(byte[] image, String clsName, String methodName, String signature) {
        Read rd = read(image);
        ClassDef cls = findClass(rd.classes, clsName, "DEX");
        MethodDef m = findMethod(cls, methodName, signature, cls.getType().getName());
        return SmaliIO.printMethod(m);
    }
}
