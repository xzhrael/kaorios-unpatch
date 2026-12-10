import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Java port of the kaorios-unpatch Python engine (dex_inspector.py + unpatch_engine.py).
 * Runs on-device via dalvikvm as unpatcher.dex so the module can patch JARs at flash time.
 * Must stay byte-equivalent with the Python implementation; scripts/test_equivalence.py checks it.
 */
public class Unpatcher {

    // ---------- data model ----------

    static final class MethodRef {
        final int index;
        final String classDesc;
        final String name;
        final String proto;

        MethodRef(int index, String classDesc, String name, String proto) {
            this.index = index;
            this.classDesc = classDesc;
            this.name = name;
            this.proto = proto;
        }

        String fullSig() {
            return classDesc + "->" + name + proto;
        }
    }

    static final class Instr {
        final int unitOffset;
        final int byteOffset;
        final int opcode;
        final int widthUnits;
        final int[] rawUnits;

        Instr(int unitOffset, int byteOffset, int opcode, int widthUnits, int[] rawUnits) {
            this.unitOffset = unitOffset;
            this.byteOffset = byteOffset;
            this.opcode = opcode;
            this.widthUnits = widthUnits;
            this.rawUnits = rawUnits;
        }
    }

    static final class TryBlock {
        final int startUnit;
        final int unitCount;
        final int endUnit;

        TryBlock(int startUnit, int unitCount) {
            this.startUnit = startUnit;
            this.unitCount = unitCount;
            this.endUnit = startUnit + unitCount;
        }
    }

    static final class HookCallSite {
        final String dexName;
        final String callerClass;
        final String callerMethod;
        final String callerProto;
        final int registersSize;
        final int insSize;
        final int insnsByteOffset;
        final int insnsUnitCount;
        final int callUnitIndex;
        final MethodRef target;
        final Instr[] instructions;
        final TryBlock[] tries;

        HookCallSite(String dexName, String callerClass, String callerMethod, String callerProto,
                     int registersSize, int insSize, int insnsByteOffset, int insnsUnitCount,
                     int callUnitIndex, MethodRef target, Instr[] instructions, TryBlock[] tries) {
            this.dexName = dexName;
            this.callerClass = callerClass;
            this.callerMethod = callerMethod;
            this.callerProto = callerProto;
            this.registersSize = registersSize;
            this.insSize = insSize;
            this.insnsByteOffset = insnsByteOffset;
            this.insnsUnitCount = insnsUnitCount;
            this.callUnitIndex = callUnitIndex;
            this.target = target;
            this.instructions = instructions;
            this.tries = tries;
        }
    }

    static final class DexInspection {
        final String dexName;
        final String dexVersion;
        final int totalClasses;
        final List<String> kaoriosClasses;
        final int nonKaoriosClassesCount;
        final List<HookCallSite> hookSites;
        final String detectedGeneration;

        DexInspection(String dexName, String dexVersion, int totalClasses, List<String> kaoriosClasses,
                      int nonKaoriosClassesCount, List<HookCallSite> hookSites, String detectedGeneration) {
            this.dexName = dexName;
            this.dexVersion = dexVersion;
            this.totalClasses = totalClasses;
            this.kaoriosClasses = kaoriosClasses;
            this.nonKaoriosClassesCount = nonKaoriosClassesCount;
            this.hookSites = hookSites;
            this.detectedGeneration = detectedGeneration;
        }

        String classification() {
            if (kaoriosClasses.isEmpty() && hookSites.isEmpty()) return "clean";
            if (!kaoriosClasses.isEmpty() && nonKaoriosClassesCount == 0 && hookSites.isEmpty()) return "dedicated_kaorios";
            if (!kaoriosClasses.isEmpty()) return "mixed_kaorios";
            return "patched_caller";
        }
    }

    static final class PatchAction {
        final String description;
        final int startUnit;
        final int endUnit;
        final int[] replacementUnits;

        PatchAction(String description, int startUnit, int endUnit, int[] replacementUnits) {
            this.description = description;
            this.startUnit = startUnit;
            this.endUnit = endUnit;
            this.replacementUnits = replacementUnits;
        }
    }

    static final class JarReport {
        final String jarName;
        final List<String> droppedDex;
        final List<String> mixedDex;
        final List<String> patchedHooks;

        JarReport(String jarName, List<String> droppedDex, List<String> mixedDex, List<String> patchedHooks) {
            this.jarName = jarName;
            this.droppedDex = droppedDex;
            this.mixedDex = mixedDex;
            this.patchedHooks = patchedHooks;
        }
    }

    static final class CodeItem {
        final int registersSize;
        final int insSize;
        final int insnsByteOffset;
        final int insnsSize;
        final Instr[] instructions;
        final TryBlock[] tries;

        CodeItem(int registersSize, int insSize, int insnsByteOffset, int insnsSize,
                 Instr[] instructions, TryBlock[] tries) {
            this.registersSize = registersSize;
            this.insSize = insSize;
            this.insnsByteOffset = insnsByteOffset;
            this.insnsSize = insnsSize;
            this.instructions = instructions;
            this.tries = tries;
        }
    }

    // ---------- constants ----------

    static final String[] KAORIOS_PREFIXES = {
            "Landroid/security/kaorios/",
            "Lcom/kousei/framework/",
            "Lcom/android/internal/util/kaorios/"
    };

    static final Set<Integer> INVOKE_METHOD_OPCODES = new HashSet<>(Arrays.asList(
            0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78));

    static final Set<Integer> IF_BRANCH_OPCODES = new HashSet<>();
    static final Set<Integer> RETURN_OPCODES = new HashSet<>(Arrays.asList(0x0E, 0x0F, 0x10, 0x11));
    static final Set<Integer> MOVE_RESULT_OPCODES = new HashSet<>(Arrays.asList(0x0A, 0x0B, 0x0C));

    static {
        for (int op = 0x32; op < 0x3E; op++) IF_BRANCH_OPCODES.add(op);
    }

    static final Map<String, Map<Integer, Integer>> PASSTHROUGH_ARG_INDEX = new HashMap<>();

    static {
        Map<Integer, Integer> m;
        m = new HashMap<>();
        m.put(1, 0);
        m.put(3, 2);
        PASSTHROUGH_ARG_INDEX.put("CertificateChainIfNeeded", m);
        m = new HashMap<>();
        m.put(1, 0);
        m.put(3, 2);
        PASSTHROUGH_ARG_INDEX.put("KaoriGetCertificateChain", m);
        m = new HashMap<>();
        m.put(1, 0);
        PASSTHROUGH_ARG_INDEX.put("KaoriGetKeyEntry", m);
        m = new HashMap<>();
        m.put(5, 4);
        PASSTHROUGH_ARG_INDEX.put("filterInstallerPackageName", m);
        m = new HashMap<>();
        m.put(3, 0);
        PASSTHROUGH_ARG_INDEX.put("filterPhenotypeQueryResult", m);
        m = new HashMap<>();
        m.put(2, 1);
        PASSTHROUGH_ARG_INDEX.put("getSpoofedProperty", m);
        PASSTHROUGH_ARG_INDEX.put("OnGetKeyEntry", new HashMap<>());
        m = new HashMap<>();
        m.put(2, 0);
        PASSTHROUGH_ARG_INDEX.put("KaoriFeatureBlock", m);
    }

    // Standard Dalvik bytecode width (in 16-bit code units) indexed by opcode 0x00..0xFF.
    // 0 marks unused/reserved opcodes; payload pseudo-opcodes (0x0100, 0x0200, 0x0300) handled separately.
    static final int[] DALVIK_WIDTHS = {
            1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,  // 0x00..0x0f
            1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,  // 0x10..0x1f
            2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,  // 0x20..0x2f
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0,  // 0x30..0x3f
            0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 0x40..0x4f
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 0x50..0x5f
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,  // 0x60..0x6f
            3, 3, 3, 0, 3, 3, 3, 3, 3, 0, 0, 1, 1, 1, 1, 1,  // 0x70..0x7f
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // 0x80..0x8f
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 0x90..0x9f
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 0xa0..0xaf
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // 0xb0..0xbf
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // 0xc0..0xcf
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 0xd0..0xdf
            2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  // 0xe0..0xef
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 3, 3, 2, 2   // 0xf0..0xff
    };

    // ---------- DEX parsing ----------

    static boolean isKaoriosDescriptor(String desc) {
        for (String p : KAORIOS_PREFIXES) if (desc.startsWith(p)) return true;
        return false;
    }

    static int[] readUleb128(byte[] data, int offset) {
        int result = 0;
        int shift = 0;
        while (shift < 35) {
            int b = data[offset++] & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) return new int[]{result, offset};
            shift += 7;
        }
        throw new IllegalArgumentException(String.format("Malformed ULEB128 at offset 0x%x", offset));
    }

    static int payloadWidthUnits(int[] units, int pos) {
        int ident = units[pos];
        if (ident == 0x0100) return units[pos + 1] * 2 + 4;   // packed-switch-payload
        if (ident == 0x0200) return units[pos + 1] * 4 + 2;   // sparse-switch-payload
        if (ident == 0x0300) {                                // fill-array-data-payload
            int elemWidth = units[pos + 1];
            int elemCount = units[pos + 2] | (units[pos + 3] << 16);
            return (elemCount * elemWidth + 1) / 2 + 4;
        }
        throw new IllegalArgumentException(String.format("Unknown Dalvik payload ident 0x%04x at unit %d", ident, pos));
    }

    static Instr[] decodeInstructions(byte[] insnsBytes, int insnsFileOffset) {
        int unitCount = insnsBytes.length / 2;
        int[] units = new int[unitCount];
        for (int i = 0; i < unitCount; i++) {
            units[i] = (insnsBytes[2 * i] & 0xFF) | ((insnsBytes[2 * i + 1] & 0xFF) << 8);
        }
        List<Instr> decoded = new ArrayList<>();
        int pos = 0;
        while (pos < unitCount) {
            int word0 = units[pos];
            int opcode = word0 & 0xFF;
            int width;
            if (opcode == 0x00) {
                int hi = (word0 >>> 8) & 0xFF;
                if (hi == 0x01 || hi == 0x02 || hi == 0x03) {
                    width = payloadWidthUnits(units, pos);
                } else {
                    width = DALVIK_WIDTHS[opcode];
                    if (width == 0) throw new IllegalArgumentException(
                            String.format("Unsupported Dalvik opcode 0x%02x at byte 0x%x", opcode, insnsFileOffset + pos * 2));
                }
            } else {
                width = DALVIK_WIDTHS[opcode];
                if (width == 0) throw new IllegalArgumentException(
                        String.format("Unsupported Dalvik opcode 0x%02x at byte 0x%x", opcode, insnsFileOffset + pos * 2));
            }
            if (pos + width > unitCount) throw new IllegalArgumentException(
                    String.format("Truncated Dalvik opcode 0x%02x at unit %d/%d", opcode, pos, unitCount));
            int[] raw = Arrays.copyOfRange(units, pos, pos + width);
            decoded.add(new Instr(pos, insnsFileOffset + pos * 2, opcode, width, raw));
            pos += width;
        }
        return decoded.toArray(new Instr[0]);
    }

    static final class DexFile {
        final String name;
        final byte[] data;
        final String version;
        final int stringIdsSize, stringIdsOff;
        final int typeIdsSize, typeIdsOff;
        final int protoIdsSize, protoIdsOff;
        final int methodIdsSize, methodIdsOff;
        final int classDefsSize, classDefsOff;
        private final Map<Integer, String> strings = new HashMap<>();
        private final Map<Integer, String> types = new HashMap<>();
        private final Map<Integer, String> protos = new HashMap<>();
        private final Map<Integer, MethodRef> methods = new HashMap<>();

        DexFile(String name, byte[] data) {
            boolean magic = data.length >= 112
                    && (data[0] & 0xFF) == 'd' && (data[1] & 0xFF) == 'e'
                    && (data[2] & 0xFF) == 'x' && (data[3] & 0xFF) == '\n'
                    && data[7] == 0;
            if (!magic) throw new IllegalArgumentException(name + ": invalid DEX magic header");
            this.name = name;
            this.data = data;
            this.version = new String(data, 4, 3, StandardCharsets.ISO_8859_1);
            int hdrSize = intAt(32);
            if (hdrSize != data.length)
                throw new IllegalArgumentException(name + ": DEX header file_size (" + hdrSize + ") != " + data.length);
            stringIdsSize = intAt(56);
            stringIdsOff = intAt(60);
            typeIdsSize = intAt(64);
            typeIdsOff = intAt(68);
            protoIdsSize = intAt(72);
            protoIdsOff = intAt(76);
            methodIdsSize = intAt(88);
            methodIdsOff = intAt(92);
            classDefsSize = intAt(96);
            classDefsOff = intAt(100);
        }

        int intAt(int off) {
            return (data[off] & 0xFF) | ((data[off + 1] & 0xFF) << 8)
                    | ((data[off + 2] & 0xFF) << 16) | ((data[off + 3] & 0xFF) << 24);
        }

        int shortAt(int off) {
            return (data[off] & 0xFF) | ((data[off + 1] & 0xFF) << 8);
        }

        String getString(int idx) {
            String cached = strings.get(idx);
            if (cached != null) return cached;
            int strOff = intAt(stringIdsOff + idx * 4);
            int[] r = readUleb128(data, strOff);
            int cur = r[1];
            int end = cur;
            while (end < data.length && data[end] != 0) end++;
            if (end == data.length) throw new IllegalArgumentException(name + ": unterminated string at 0x" + Integer.toHexString(strOff));
            String val = new String(data, cur, end - cur, StandardCharsets.UTF_8);
            strings.put(idx, val);
            return val;
        }

        String getType(int idx) {
            String cached = types.get(idx);
            if (cached != null) return cached;
            int strIdx = intAt(typeIdsOff + idx * 4);
            String val = getString(strIdx);
            types.put(idx, val);
            return val;
        }

        String getProto(int idx) {
            String cached = protos.get(idx);
            if (cached != null) return cached;
            int base = protoIdsOff + idx * 12;
            int retTypeIdx = intAt(base + 4);
            int paramsOff = intAt(base + 8);
            String retDesc = getType(retTypeIdx);
            StringBuilder params = new StringBuilder();
            if (paramsOff != 0) {
                int count = intAt(paramsOff);
                for (int i = 0; i < count; i++) {
                    int ti = shortAt(paramsOff + 4 + i * 2);
                    params.append(getType(ti));
                }
            }
            String val = "(" + params + ")" + retDesc;
            protos.put(idx, val);
            return val;
        }

        MethodRef getMethod(int idx) {
            MethodRef cached = methods.get(idx);
            if (cached != null) return cached;
            int base = methodIdsOff + idx * 8;
            int clsIdx = shortAt(base);
            int protoIdx = shortAt(base + 2);
            int nameIdx = intAt(base + 4);
            MethodRef ref = new MethodRef(idx, getType(clsIdx), getString(nameIdx), getProto(protoIdx));
            methods.put(idx, ref);
            return ref;
        }

        Map<Integer, MethodRef> kaoriosMethodIds() {
            Map<Integer, MethodRef> matches = new HashMap<>();
            for (int idx = 0; idx < methodIdsSize; idx++) {
                int clsIdx = shortAt(methodIdsOff + idx * 8);
                if (isKaoriosDescriptor(getType(clsIdx))) matches.put(idx, getMethod(idx));
            }
            return matches;
        }

        CodeItem parseCodeItem(int codeOff) {
            int registersSize = shortAt(codeOff);
            int insSize = shortAt(codeOff + 2);
            int triesSize = shortAt(codeOff + 6);
            int insnsSize = intAt(codeOff + 12);
            int insnsByteOff = codeOff + 16;
            Instr[] instructions = decodeInstructions(
                    Arrays.copyOfRange(data, insnsByteOff, insnsByteOff + insnsSize * 2), insnsByteOff);
            List<TryBlock> tries = new ArrayList<>();
            if (triesSize > 0) {
                int triesOff = insnsByteOff + insnsSize * 2;
                if ((insnsSize & 1) == 1) triesOff += 2;
                for (int t = 0; t < triesSize; t++) {
                    int startAddr = intAt(triesOff + t * 8);
                    int insnCount = shortAt(triesOff + t * 8 + 4);
                    tries.add(new TryBlock(startAddr, insnCount));
                }
            }
            return new CodeItem(registersSize, insSize, insnsByteOff, insnsSize, instructions, tries.toArray(new TryBlock[0]));
        }

        DexInspection inspect() {
            List<String> kaoriosClasses = new ArrayList<>();
            int nonKaoriosCount = 0;
            boolean kaoriosTypePresent = false;
            for (int idx = 0; idx < typeIdsSize; idx++) {
                if (isKaoriosDescriptor(getType(idx))) {
                    kaoriosTypePresent = true;
                    break;
                }
            }
            Map<Integer, MethodRef> targetMethods = kaoriosTypePresent ? kaoriosMethodIds() : new HashMap<>();
            List<HookCallSite> hookSites = new ArrayList<>();

            for (int cIdx = 0; cIdx < classDefsSize; cIdx++) {
                int base = classDefsOff + cIdx * 32;
                int clsIdx = intAt(base);
                int classDataOff = intAt(base + 24);
                String clsDesc = getType(clsIdx);
                if (isKaoriosDescriptor(clsDesc)) {
                    kaoriosClasses.add(clsDesc);
                    continue;
                }
                nonKaoriosCount++;
                if (targetMethods.isEmpty() || classDataOff == 0) continue;

                int cur = classDataOff;
                int[] r;
                r = readUleb128(data, cur);
                int staticFields = r[0];
                cur = r[1];
                r = readUleb128(data, cur);
                int instanceFields = r[0];
                cur = r[1];
                r = readUleb128(data, cur);
                int directMethods = r[0];
                cur = r[1];
                r = readUleb128(data, cur);
                int virtualMethods = r[0];
                cur = r[1];

                for (int i = 0; i < staticFields + instanceFields; i++) {
                    r = readUleb128(data, cur);
                    cur = r[1];
                    r = readUleb128(data, cur);
                    cur = r[1];
                }

                for (int group = 0; group < 2; group++) {
                    int methodCount = group == 0 ? directMethods : virtualMethods;
                    int methodIdx = 0;
                    for (int i = 0; i < methodCount; i++) {
                        r = readUleb128(data, cur);
                        int diff = r[0];
                        cur = r[1];
                        r = readUleb128(data, cur);
                        cur = r[1];
                        r = readUleb128(data, cur);
                        int codeOff = r[0];
                        cur = r[1];
                        methodIdx += diff;
                        if (codeOff == 0) continue;
                        CodeItem code = parseCodeItem(codeOff);
                        for (int pos = 0; pos < code.instructions.length; pos++) {
                            Instr instr = code.instructions[pos];
                            if (INVOKE_METHOD_OPCODES.contains(instr.opcode)) {
                                int mIdx = instr.rawUnits[1];
                                MethodRef target = targetMethods.get(mIdx);
                                if (target != null) {
                                    MethodRef caller = getMethod(methodIdx);
                                    hookSites.add(new HookCallSite(name, clsDesc, caller.name, caller.proto,
                                            code.registersSize, code.insSize, code.insnsByteOffset, code.insnsSize,
                                            pos, target, code.instructions, code.tries));
                                }
                            }
                        }
                    }
                }
            }
            String generation = inferGeneration(kaoriosClasses, hookSites);
            return new DexInspection(name, version, classDefsSize, kaoriosClasses, nonKaoriosCount,
                    hookSites, generation);
        }
    }

    static String inferGeneration(List<String> kaoriosClasses, List<HookCallSite> hookSites) {
        Set<String> allDescs = new HashSet<>(kaoriosClasses);
        Set<String> allNames = new HashSet<>();
        Set<String> allProtos = new HashSet<>();
        for (HookCallSite s : hookSites) {
            allDescs.add(s.target.classDesc);
            allNames.add(s.target.name);
            allProtos.add(s.target.fullSig());
        }
        if (allDescs.isEmpty()) return null;
        for (String d : allDescs)
            if (d.startsWith("Landroid/security/kaorios/settings/")) return "v2.0.6+";
        if (allDescs.contains("Landroid/security/kaorios/PifNative;")
                || allDescs.contains("Landroid/security/kaorios/CustomKeyStoreSpi;")
                || allDescs.contains("Landroid/security/kaorios/CustomProvider;"))
            return "v2.0.6+";
        if (allNames.contains("shouldHideAppListForCaller")
                || allNames.contains("filterInstallerPackageName")
                || allNames.contains("filterPhenotypeQueryResult")
                || allNames.contains("getSpoofedProperty")
                || allProtos.contains("Landroid/security/kaorios/KaoriosHook;->initActivityThread(Ljava/lang/Object;)V"))
            return "v2.0.6+";
        for (String d : allDescs)
            if (d.startsWith("Landroid/security/kaorios/") || d.startsWith("Lcom/kousei/framework/"))
                return "v2.0.3+";
        for (String d : allDescs)
            if (d.startsWith("Lcom/android/internal/util/kaorios/")) return "v1.0.9";
        return null;
    }

    static List<DexInspection> inspectJar(Path jarPath) throws IOException {
        List<String> dexNames = new ArrayList<>();
        List<DexInspection> results = new ArrayList<>();
        try (ZipFile zf = new ZipFile(jarPath.toFile())) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.startsWith("classes") && n.endsWith(".dex")) dexNames.add(n);
            }
            dexNames.sort(Comparator
                    .<String, Boolean>comparing(s -> !s.equals("classes.dex"))
                    .thenComparingInt(String::length)
                    .thenComparing(Comparator.naturalOrder()));
            for (String dexName : dexNames) {
                byte[] bytes = readAll(zf.getInputStream(zf.getEntry(dexName)));
                results.add(new DexFile(dexName, bytes).inspect());
            }
        }
        return results;
    }

    static String detectJarGeneration(List<DexInspection> inspections) {
        Map<String, Integer> priority = new HashMap<>();
        priority.put("v2.0.6+", 3);
        priority.put("v2.0.3+", 2);
        priority.put("v1.0.9", 1);
        String best = null;
        for (DexInspection item : inspections) {
            String gen = item.detectedGeneration;
            if (gen != null && (best == null || priority.getOrDefault(gen, 0) > priority.getOrDefault(best, 0)))
                best = gen;
        }
        return best;
    }

    // ---------- unpatch engine ----------

    static int signed16(int val) {
        return (val & 0x8000) != 0 ? val - 0x10000 : val;
    }

    static int signed8(int val) {
        return (val & 0x80) != 0 ? val - 0x100 : val;
    }

    static Integer branchTargetUnit(Instr instr) {
        int op = instr.opcode;
        if (IF_BRANCH_OPCODES.contains(op)) return instr.unitOffset + signed16(instr.rawUnits[1]);
        if (op == 0x28) return instr.unitOffset + signed8((instr.rawUnits[0] >>> 8) & 0xFF);   // goto +AA
        if (op == 0x29) return instr.unitOffset + signed16(instr.rawUnits[1]);                 // goto/16
        if (op == 0x2A) {                                                                      // goto/32
            long offset = (instr.rawUnits[1] & 0xFFFFL) | ((instr.rawUnits[2] & 0xFFFFL) << 16);
            if ((offset & 0x80000000L) != 0) offset -= 0x100000000L;
            return instr.unitOffset + (int) offset;
        }
        return null;
    }

    static boolean externalBranchInto(Instr[] instructions, int startUnit, int endUnit) {
        for (Instr instr : instructions) {
            if (startUnit <= instr.unitOffset && instr.unitOffset < endUnit) continue;
            Integer target = branchTargetUnit(instr);
            if (target != null && startUnit < target && target < endUnit) return true;
        }
        return false;
    }

    static boolean partiallyOverlapsTry(TryBlock[] tries, int startUnit, int endUnit) {
        for (TryBlock tb : tries) {
            boolean overlaps = tb.startUnit < endUnit && tb.endUnit > startUnit;
            if (!overlaps) continue;
            boolean contained = startUnit <= tb.startUnit && tb.endUnit <= endUnit;
            boolean coversWhole = tb.startUnit <= startUnit && endUnit <= tb.endUnit;
            if (!contained && !coversWhole) return true;
        }
        return false;
    }

    static int[] invokeRegisters(Instr instr) {
        int opcode = instr.opcode;
        if (opcode >= 0x6E && opcode <= 0x72) {
            int count = (instr.rawUnits[0] >>> 12) & 0xF;
            int g = (instr.rawUnits[0] >>> 8) & 0xF;
            int argWord = instr.rawUnits[2];
            int[] regs = {argWord & 0xF, (argWord >>> 4) & 0xF, (argWord >>> 8) & 0xF, (argWord >>> 12) & 0xF, g};
            return Arrays.copyOf(regs, count);
        }
        if (opcode >= 0x74 && opcode <= 0x78) {
            int count = (instr.rawUnits[0] >>> 8) & 0xFF;
            int start = instr.rawUnits[2];
            int[] regs = new int[count];
            for (int i = 0; i < count; i++) regs[i] = start + i;
            return regs;
        }
        return new int[0];
    }

    static int[] encodeMove(int dest, int src, boolean isObject, int slotUnits) {
        if (dest == src) return new int[slotUnits];
        int[] words;
        if (dest < 16 && src < 16) {
            int op = isObject ? 0x07 : 0x01;
            words = new int[]{op | ((dest & 0xF) << 8) | ((src & 0xF) << 12)};
        } else if (dest < 256 && src < 65536 && slotUnits >= 2) {
            int op = isObject ? 0x08 : 0x02;
            words = new int[]{op | ((dest & 0xFF) << 8), src};
        } else if (slotUnits >= 3) {
            int op = isObject ? 0x09 : 0x03;
            words = new int[]{op, dest, src};
        } else {
            throw new IllegalArgumentException("Cannot fit move v" + dest + ", v" + src + " into " + slotUnits + " code units");
        }
        return Arrays.copyOf(words, slotUnits);
    }

    static PatchAction findGuardBlock(HookCallSite site) {
        Instr[] insns = site.instructions;
        int idx = site.callUnitIndex;
        if (idx + 2 >= insns.length) return null;

        Instr moveRes = insns[idx + 1];
        if (!MOVE_RESULT_OPCODES.contains(moveRes.opcode)) return null;
        int resReg = (moveRes.rawUnits[0] >>> 8) & 0xFF;

        Integer branchIdx = null;
        for (int probe = idx + 2; probe < Math.min(idx + 7, insns.length); probe++) {
            int op = insns[probe].opcode;
            if ((op == 0x38 || op == 0x39) && ((insns[probe].rawUnits[0] >>> 8) & 0xFF) == resReg) {
                branchIdx = probe;
                break;
            }
        }
        if (branchIdx == null) return null;

        Integer targetUnit = branchTargetUnit(insns[branchIdx]);
        if (targetUnit == null || targetUnit <= insns[branchIdx].unitOffset) return null;

        Integer targetIdx = null;
        for (int i = 0; i < insns.length; i++) {
            if (insns[i].unitOffset == targetUnit) {
                targetIdx = i;
                break;
            }
        }
        if (targetIdx == null || targetIdx <= branchIdx + 1) return null;
        Instr lastGuarded = insns[targetIdx - 1];
        if (!RETURN_OPCODES.contains(lastGuarded.opcode)) {
            // Compiler-generated guards end the hook path with `goto <after stock>` instead of
            // `return`. Erasing the goto makes execution fall through into the stock code.
            boolean isGoto = lastGuarded.opcode == 0x28 || lastGuarded.opcode == 0x29 || lastGuarded.opcode == 0x2A;
            Integer gotoTarget = branchTargetUnit(lastGuarded);
            if (!isGoto || gotoTarget == null || gotoTarget < targetUnit) return null;
        }

        int startIdx = idx;
        if (site.target.name.equals("shouldHideAppListForCaller")) {
            for (int back = idx - 1; back >= 0; back--) {
                Instr b = insns[back];
                if ((b.opcode == 0x38 || b.opcode == 0x39) && Objects.equals(branchTargetUnit(b), targetUnit)) {
                    startIdx = back;
                } else if (b.unitOffset == 0 && startIdx != idx) {
                    break;
                } else if ((b.opcode == 0x07 || b.opcode == 0x08 || b.opcode == 0x09
                        || b.opcode == 0x01 || b.opcode == 0x02 || b.opcode == 0x03)
                        && b.unitOffset < insns[startIdx].unitOffset) {
                    break;
                }
            }
        } else if (idx >= 3 && insns[idx - 1].opcode == 0x54) {
            for (int back = idx - 1; back >= Math.max(-1, idx - 6); back--) {
                if (insns[back].unitOffset == 0) {
                    startIdx = back;
                    break;
                }
            }
        }

        int startUnit = insns[startIdx].unitOffset;
        int endUnit = targetUnit;
        if (externalBranchInto(insns, startUnit, endUnit)) return null;
        if (partiallyOverlapsTry(site.tries, startUnit, endUnit)) return null;

        int unitLen = endUnit - startUnit;
        return new PatchAction(
                String.format("guard-nop %s->%s [%d..%d)", site.callerClass, site.callerMethod, startUnit, endUnit),
                startUnit, endUnit, new int[unitLen]);
    }

    static PatchAction buildPatchAction(HookCallSite site) {
        Instr[] insns = site.instructions;
        Instr call = insns[site.callUnitIndex];

        if (site.target.proto.endsWith(")V")) {
            return new PatchAction(
                    String.format("void-nop %s->%s -> %s", site.callerClass, site.callerMethod, site.target.name),
                    call.unitOffset, call.unitOffset + call.widthUnits, new int[call.widthUnits]);
        }

        PatchAction guard = findGuardBlock(site);
        if (guard != null) return guard;

        if (site.callUnitIndex + 1 < insns.length) {
            Instr next = insns[site.callUnitIndex + 1];
            if (MOVE_RESULT_OPCODES.contains(next.opcode)) {
                int destReg = (next.rawUnits[0] >>> 8) & 0xFF;
                int[] argRegs = invokeRegisters(call);
                Map<Integer, Integer> argMap = PASSTHROUGH_ARG_INDEX.getOrDefault(site.target.name, Collections.emptyMap());
                Integer srcIdx = argMap.get(argRegs.length);
                if (srcIdx == null && argRegs.length == 1 && site.target.proto.indexOf(')') >= 0) {
                    String retType = site.target.proto.substring(site.target.proto.indexOf(')') + 1);
                    if (site.target.proto.equals("(" + retType + ")" + retType)) srcIdx = 0;
                }
                if (srcIdx != null) {
                    int srcReg = argRegs[srcIdx];
                    int startUnit = call.unitOffset;
                    int endUnit = next.unitOffset + next.widthUnits;
                    boolean isObj = next.opcode == 0x0C;
                    int[] repl = encodeMove(destReg, srcReg, isObj, endUnit - startUnit);
                    return new PatchAction(
                            String.format("filter-bypass %s->%s -> %s", site.callerClass, site.callerMethod, site.target.name),
                            startUnit, endUnit, repl);
                }
                if (site.target.proto.endsWith(")Z") && next.opcode == 0x0A && destReg < 16) {
                    int startUnit = call.unitOffset;
                    int endUnit = next.unitOffset + next.widthUnits;
                    int constFalse = 0x12 | ((destReg & 0xF) << 8);
                    int[] repl = new int[endUnit - startUnit];
                    repl[0] = constFalse;
                    return new PatchAction(
                            String.format("bool-false %s->%s -> %s", site.callerClass, site.callerMethod, site.target.name),
                            startUnit, endUnit, repl);
                }
            }
        }

        throw new IllegalArgumentException(
                "Unsupported hook pattern in " + site.dexName + ": " + site.callerClass + "->"
                        + site.callerMethod + site.callerProto + " calls " + site.target.fullSig()
                        + " at code unit " + call.unitOffset + " [" + describeSite(site) + "]");
    }

    // Compact instruction dump around the hook call so an install log shows the real shape.
    static String describeSite(HookCallSite site) {
        int from = Math.max(0, site.callUnitIndex - 4);
        int to = Math.min(site.instructions.length, site.callUnitIndex + 12);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) {
            Instr ins = site.instructions[i];
            if (sb.length() > 0) sb.append(' ');
            sb.append(i == site.callUnitIndex ? "*" : "")
                    .append("u").append(ins.unitOffset)
                    .append(":0x").append(String.format("%02x", ins.opcode));
        }
        return sb.toString();
    }

    static Map.Entry<byte[], List<String>> applyDexPatches(String dexName, byte[] raw, DexInspection inspection)
            throws java.security.NoSuchAlgorithmException {
        byte[] buf = raw.clone();
        Map<Integer, List<PatchAction>> actionsByMethod = new LinkedHashMap<>();

        for (HookCallSite site : inspection.hookSites) {
            PatchAction action = buildPatchAction(site);
            actionsByMethod.computeIfAbsent(site.insnsByteOffset, k -> new ArrayList<>()).add(action);
        }

        List<String> appliedLogs = new ArrayList<>();
        for (Map.Entry<Integer, List<PatchAction>> entry : actionsByMethod.entrySet()) {
            int insnsOff = entry.getKey();
            List<PatchAction> methodActions = entry.getValue();
            methodActions.sort((a, b) -> a.startUnit != b.startUnit
                    ? Integer.compare(a.startUnit, b.startUnit)
                    : Integer.compare(b.endUnit, a.endUnit));

            List<PatchAction> uniqueActions = new ArrayList<>();
            List<int[]> seenSpans = new ArrayList<>();
            for (PatchAction act : methodActions) {
                boolean contained = false;
                for (int[] se : seenSpans) {
                    if (se[0] <= act.startUnit && act.endUnit <= se[1]) {
                        contained = true;
                        break;
                    }
                }
                if (contained) continue;
                for (int[] se : seenSpans) {
                    if (!(act.endUnit <= se[0] || se[1] <= act.startUnit))
                        throw new IllegalArgumentException(dexName
                                + ": overlapping patch actions near insns 0x" + Integer.toHexString(insnsOff));
                }
                seenSpans.add(new int[]{act.startUnit, act.endUnit});
                uniqueActions.add(act);
            }

            for (PatchAction act : uniqueActions) {
                int byteStart = insnsOff + act.startUnit * 2;
                for (int i = 0; i < act.replacementUnits.length; i++) {
                    buf[byteStart + 2 * i] = (byte) (act.replacementUnits[i] & 0xFF);
                    buf[byteStart + 2 * i + 1] = (byte) ((act.replacementUnits[i] >>> 8) & 0xFF);
                }
                appliedLogs.add(act.description);
            }
        }

        // SHA-1 before Adler-32 because the checksum covers bytes 12..EOF.
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] digest = sha1.digest(Arrays.copyOfRange(buf, 32, buf.length));
        System.arraycopy(digest, 0, buf, 12, 20);
        Adler32 adler = new Adler32();
        adler.update(buf, 12, buf.length - 12);
        long checksum = adler.getValue();
        buf[8] = (byte) (checksum & 0xFF);
        buf[9] = (byte) ((checksum >>> 8) & 0xFF);
        buf[10] = (byte) ((checksum >>> 16) & 0xFF);
        buf[11] = (byte) ((checksum >>> 24) & 0xFF);

        DexFile verified = new DexFile(dexName, buf);
        if (!verified.inspect().hookSites.isEmpty()) {
            StringBuilder remaining = new StringBuilder();
            for (HookCallSite s : verified.inspect().hookSites) {
                if (remaining.length() > 0) remaining.append(", ");
                remaining.append(s.target.fullSig());
            }
            throw new IllegalArgumentException(dexName + ": verification failed, remaining hooks: " + remaining);
        }

        return new Map.Entry<byte[], List<String>>() {
            @Override public byte[] getKey() { return buf; }
            @Override public List<String> getValue() { return appliedLogs; }
            @Override public List<String> setValue(List<String> value) { throw new UnsupportedOperationException(); }
        };
    }

    static List<String> sortedDexNames(Collection<String> names) {
        List<String> sorted = new ArrayList<>(names);
        sorted.sort(Comparator
                .<String, Boolean>comparing(s -> !s.equals("classes.dex"))
                .thenComparingInt(String::length)
                .thenComparing(Comparator.naturalOrder()));
        return sorted;
    }

    static JarReport unpatchJar(Path srcJar, Path dstJar) throws IOException, java.security.NoSuchAlgorithmException {
        Map<String, DexInspection> inspections = new LinkedHashMap<>();
        for (DexInspection item : inspectJar(srcJar)) inspections.put(item.dexName, item);

        List<String> dropped = new ArrayList<>();
        List<String> mixed = new ArrayList<>();
        List<String> patchedLogs = new ArrayList<>();

        Path parent = dstJar.getParent();
        if (parent != null) Files.createDirectories(parent);
        Path tmpJar = dstJar.resolveSibling(dstJar.getFileName() + ".tmp");

        List<String> keptDex = new ArrayList<>();
        for (String n : sortedDexNames(inspections.keySet())) {
            if (!inspections.get(n).classification().equals("dedicated_kaorios")) keptDex.add(n);
        }
        Map<String, String> dexRename = new HashMap<>();
        for (int i = 0; i < keptDex.size(); i++) {
            dexRename.put(keptDex.get(i), i == 0 ? "classes.dex" : "classes" + (i + 1) + ".dex");
        }

        try (ZipFile zin = new ZipFile(srcJar.toFile());
             ZipOutputStream zout = new ZipOutputStream(Files.newOutputStream(tmpJar))) {
            Enumeration<? extends ZipEntry> en = zin.entries();
            while (en.hasMoreElements()) {
                ZipEntry info = en.nextElement();
                DexInspection insp = inspections.get(info.getName());
                byte[] payload;
                String outName;
                if (insp != null) {
                    if (insp.classification().equals("dedicated_kaorios")) {
                        dropped.add(info.getName());
                        continue;
                    }
                    if (insp.classification().equals("mixed_kaorios")) mixed.add(info.getName());
                    payload = readAll(zin.getInputStream(info));
                    if (!insp.hookSites.isEmpty()) {
                        Map.Entry<byte[], List<String>> r = applyDexPatches(info.getName(), payload, insp);
                        payload = r.getKey();
                        patchedLogs.addAll(r.getValue());
                    }
                    outName = dexRename.get(info.getName());
                } else {
                    payload = readAll(zin.getInputStream(info));
                    outName = info.getName();
                }

                ZipEntry out = new ZipEntry(outName);
                out.setTime(info.getTime());
                out.setMethod(info.getMethod());
                if (info.getMethod() == ZipEntry.STORED) {
                    out.setSize(payload.length);
                    CRC32 crc = new CRC32();
                    crc.update(payload);
                    out.setCrc(crc.getValue());
                }
                zout.putNextEntry(out);
                zout.write(payload);
                zout.closeEntry();
            }
        }

        Files.move(tmpJar, dstJar, StandardCopyOption.REPLACE_EXISTING);
        return new JarReport(srcJar.getFileName().toString(), dropped, mixed, patchedLogs);
    }

    static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[65536];
        int n;
        while ((n = in.read(chunk)) > 0) bos.write(chunk, 0, n);
        in.close();
        return bos.toByteArray();
    }

    // ---------- CLI ----------

    static int priorityOf(String gen) {
        if (gen == null) return 0;
        switch (gen) {
            case "v2.0.6+": return 3;
            case "v2.0.3+": return 2;
            case "v1.0.9": return 1;
            default: return 0;
        }
    }

    static int detect(String[] jars) throws IOException {
        int work = 0;
        String best = null;
        for (String j : jars) {
            Path p = Path.of(j);
            if (!Files.isRegularFile(p)) continue;
            List<DexInspection> insps = inspectJar(p);
            System.out.println("[" + p.getFileName() + "]");
            for (DexInspection i : insps) {
                System.out.println("  - " + i.dexName + " (DEX " + i.dexVersion + "): " + i.classification()
                        + ", kaorios_classes=" + i.kaoriosClasses.size() + ", hooks=" + i.hookSites.size());
                for (HookCallSite s : i.hookSites) {
                    System.out.println("      * " + s.callerClass + "->" + s.callerMethod + s.callerProto
                            + " -> " + s.target.fullSig());
                }
                if (!i.classification().equals("clean")) work++;
            }
            String g = detectJarGeneration(insps);
            if (g != null && priorityOf(g) > priorityOf(best)) best = g;
        }
        System.out.println("DETECTED=" + (best == null ? "none" : best));
        return work > 0 ? 0 : 1;
    }

    static int patch(String[] args) throws IOException, java.security.NoSuchAlgorithmException {
        if (args.length < 3) {
            System.err.println("usage: patch <profile> <srcJar> <dstJar> [srcDst...]");
            return 2;
        }
        for (int i = 1; i + 1 < args.length; i += 2) {
            Path src = Path.of(args[i]);
            Path dst = Path.of(args[i + 1]);
            JarReport rep = unpatchJar(src, dst);
            System.out.println("  " + rep.jarName + ": " + rep.patchedHooks.size()
                    + " hook(s) neutralized, dropped_dex=" + rep.droppedDex + ", mixed_dex=" + rep.mixedDex);
        }
        return 0;
    }

    static void usage() {
        System.err.println("usage: Unpatcher detect <jar>...");
        System.err.println("       Unpatcher patch <profile> <srcJar> <dstJar> [srcDst...]");
    }

    public static void main(String[] args) {
        try {
            if (args.length == 0) {
                usage();
                System.exit(2);
            }
            int code;
            switch (args[0]) {
                case "detect":
                    code = detect(Arrays.copyOfRange(args, 1, args.length));
                    break;
                case "patch":
                    code = patch(Arrays.copyOfRange(args, 1, args.length));
                    break;
                default:
                    usage();
                    code = 2;
            }
            System.exit(code);
        } catch (Exception e) {
            System.err.println("ERROR: " + e.getMessage());
            System.exit(2);
        }
    }
}
