package com.bai.dex;

import com.bai.dex.intake.Arm64ElfSymbolPrescanner;
import com.bai.dex.intake.Arm64ElfSymbolPrescanner.ScanResult;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class Arm64ElfSymbolPrescannerTest {

    @Rule
    public final TemporaryFolder tmp = new TemporaryFolder();

    private final Arm64ElfSymbolPrescanner scanner = new Arm64ElfSymbolPrescanner();

    @Test
    public void testSkipsConfirmedNonJniSupportLibrary() throws Exception {
        byte[] elf = buildElf64(
                false,
                List.of("add_ints", "JNI_OnLoad_not_exact"),
                List.of("malloc", "memcpy"),
                false,
                false,
                true);
        Path so = tmp.newFile("libsupport.so").toPath();
        Files.write(so, elf);

        ScanResult res = scanner.scan(so);
        Assert.assertTrue(res.nonJniSupportLibrary());
    }

    @Test
    public void testDetectsDefinedJavaPrefixAndJniOnLoad() throws Exception {
        Path javaSo = tmp.newFile("libjava.so").toPath();
        Files.write(javaSo, buildElf64(
                false, List.of("Java_com_example_Foo_bar"), List.of(), false, false, true));
        Assert.assertFalse(scanner.scan(javaSo).nonJniSupportLibrary());

        Path onLoadSo = tmp.newFile("libonload.so").toPath();
        Files.write(onLoadSo, buildElf64(
                false, List.of("JNI_OnLoad"), List.of(), false, false, true));
        Assert.assertFalse(scanner.scan(onLoadSo).nonJniSupportLibrary());
    }

    @Test
    public void testInitArrayWithJniOrDlopenHooksFailsOpen() throws Exception {
        for (String hook : List.of("JNI_GetCreatedJavaVMs", "dlsym", "dlopen")) {
            Path so = tmp.newFile("libinit_" + hook + ".so").toPath();
            Files.write(so, buildElf64(
                    true, List.of("helper"), List.of(hook), false, false, true));
            ScanResult res = scanner.scan(so);
            Assert.assertFalse("Expected fail-open for init_array + " + hook, res.nonJniSupportLibrary());
        }

        // Non-empty init_array without JNI_GetCreatedJavaVMs / dlsym / dlopen can safely skip
        Path safeInitSo = tmp.newFile("libsafe_init.so").toPath();
        Files.write(safeInitSo, buildElf64(
                true, List.of("helper"), List.of("printf"), false, false, true));
        Assert.assertTrue(scanner.scan(safeInitSo).nonJniSupportLibrary());
    }

    @Test
    public void testParityDiscrepanciesAndDtInitFailOpen() throws Exception {
        // Non-zero DT_INIT fails open
        Path dtInitSo = tmp.newFile("libdtinit.so").toPath();
        Files.write(dtInitSo, buildElf64(
                false, List.of("helper"), List.of(), true, false, true));
        Assert.assertFalse(scanner.scan(dtInitSo).nonJniSupportLibrary());

        // Missing/stripped section headers fails open
        Path strippedSo = tmp.newFile("libstripped.so").toPath();
        Files.write(strippedSo, buildElf64(
                false, List.of("helper"), List.of(), false, false, false));
        Assert.assertFalse(scanner.scan(strippedSo).nonJniSupportLibrary());

        // PT_DYNAMIC / SHT_DYNSYM mismatch fails open
        Path mismatchSo = tmp.newFile("libmismatch.so").toPath();
        Files.write(mismatchSo, buildElf64(
                false, List.of("helper"), List.of(), false, true, true));
        Assert.assertFalse(scanner.scan(mismatchSo).nonJniSupportLibrary());

        // Truncated file fails open
        Path truncSo = tmp.newFile("libtrunc.so").toPath();
        Files.write(truncSo, new byte[] { 0x7F, 'E', 'L', 'F', 2, 1 });
        Assert.assertFalse(scanner.scan(truncSo).nonJniSupportLibrary());
    }

    /**
     * Synthesizes a minimal valid ELF64 LE AArch64 ET_DYN shared library for pre-scanner unit tests.
     */
    public static byte[] buildElf64(
            boolean includeInitArray,
            List<String> definedSymbols,
            List<String> undefinedSymbols,
            boolean includeNonZeroDtInit,
            boolean corruptDynStrsz,
            boolean includeSectionHeaders) {
        // Build .dynstr
        ByteArrayOutputStream dynstrStream = new ByteArrayOutputStream();
        dynstrStream.write(0); // index 0 = ""
        record SymSpec(int nameOff, int shndx) {
        }
        List<SymSpec> syms = new ArrayList<>();
        syms.add(new SymSpec(0, 0)); // STN_UNDEF
        for (String name : definedSymbols) {
            int off = dynstrStream.size();
            byte[] utf = name.getBytes(StandardCharsets.US_ASCII);
            dynstrStream.write(utf, 0, utf.length);
            dynstrStream.write(0);
            syms.add(new SymSpec(off, 1)); // defined in section 1
        }
        for (String name : undefinedSymbols) {
            int off = dynstrStream.size();
            byte[] utf = name.getBytes(StandardCharsets.US_ASCII);
            dynstrStream.write(utf, 0, utf.length);
            dynstrStream.write(0);
            syms.add(new SymSpec(off, 0)); // SHN_UNDEF
        }
        byte[] dynstrBytes = dynstrStream.toByteArray();

        // Layout:
        // 0x000..0x040: ELF64 header
        // 0x040..0x0B0: 2 PHDRs (PT_LOAD, PT_DYNAMIC) = 112 bytes
        // 0x100: .dynsym (24 * syms.size())
        // align to 16 -> .dynstr
        // align to 16 -> .init_array (8 bytes if includeInitArray)
        // align to 16 -> .dynamic
        // align to 16 -> section headers (if includeSectionHeaders)
        int phoff = 64;
        int phnum = 2;
        int dynsymOff = 0x100;
        int dynsymSize = syms.size() * 24;
        int dynstrOff = align16(dynsymOff + dynsymSize);
        int dynstrSize = dynstrBytes.length;
        int initArrayOff = align16(dynstrOff + dynstrSize);
        int initArraySize = includeInitArray ? 8 : 0;
        int dynamicOff = align16(initArrayOff + initArraySize);

        List<long[]> dynEntries = new ArrayList<>();
        dynEntries.add(new long[] { 6L, dynsymOff }); // DT_SYMTAB
        dynEntries.add(new long[] { 5L, dynstrOff }); // DT_STRTAB
        dynEntries.add(new long[] { 10L, corruptDynStrsz ? dynstrSize + 16L : dynstrSize }); // DT_STRSZ
        dynEntries.add(new long[] { 11L, 24L }); // DT_SYMENT
        if (includeNonZeroDtInit) {
            dynEntries.add(new long[] { 12L, 0x1000L }); // DT_INIT
        }
        if (includeInitArray) {
            dynEntries.add(new long[] { 25L, initArrayOff }); // DT_INIT_ARRAY
            dynEntries.add(new long[] { 27L, initArraySize }); // DT_INIT_ARRAYSZ
        }
        dynEntries.add(new long[] { 0L, 0L }); // DT_NULL

        int dynamicSize = dynEntries.size() * 16;
        int shoff = align16(dynamicOff + dynamicSize);
        int shnum = includeSectionHeaders ? (includeInitArray ? 4 : 3) : 0;
        int totalSize = shoff + shnum * 64;

        byte[] out = new byte[totalSize];
        ByteBuffer bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);

        // ELF64 header
        out[0] = 0x7F;
        out[1] = 'E';
        out[2] = 'L';
        out[3] = 'F';
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        bb.putShort(16, (short) 3);   // ET_DYN
        bb.putShort(18, (short) 183); // EM_AARCH64
        bb.putInt(20, 1);             // EV_CURRENT
        bb.putLong(32, phoff);
        bb.putLong(40, includeSectionHeaders ? shoff : 0L);
        bb.putShort(52, (short) 64);
        bb.putShort(54, (short) 56);
        bb.putShort(56, (short) phnum);
        bb.putShort(58, (short) 64);
        bb.putShort(60, (short) shnum);
        bb.putShort(62, (short) 0);

        // PHDR 0: PT_LOAD covering [0..shoff) with p_vaddr == p_offset
        int p0 = phoff;
        bb.putInt(p0, 1); // PT_LOAD
        bb.putInt(p0 + 4, 5); // PF_R | PF_X
        bb.putLong(p0 + 8, 0L);
        bb.putLong(p0 + 16, 0L);
        bb.putLong(p0 + 24, 0L);
        bb.putLong(p0 + 32, totalSize);
        bb.putLong(p0 + 40, totalSize);
        bb.putLong(p0 + 48, 0x1000L);

        // PHDR 1: PT_DYNAMIC
        int p1 = phoff + 56;
        bb.putInt(p1, 2); // PT_DYNAMIC
        bb.putInt(p1 + 4, 6); // PF_R | PF_W
        bb.putLong(p1 + 8, dynamicOff);
        bb.putLong(p1 + 16, dynamicOff);
        bb.putLong(p1 + 24, dynamicOff);
        bb.putLong(p1 + 32, dynamicSize);
        bb.putLong(p1 + 40, dynamicSize);
        bb.putLong(p1 + 48, 8L);

        // .dynsym
        for (int i = 0; i < syms.size(); i++) {
            int base = dynsymOff + i * 24;
            SymSpec s = syms.get(i);
            bb.putInt(base, s.nameOff());
            bb.put(base + 4, (byte) 0x12); // STB_GLOBAL | STT_FUNC
            bb.putShort(base + 6, (short) s.shndx());
        }

        // .dynstr
        System.arraycopy(dynstrBytes, 0, out, dynstrOff, dynstrBytes.length);

        // .dynamic
        for (int i = 0; i < dynEntries.size(); i++) {
            int base = dynamicOff + i * 16;
            bb.putLong(base, dynEntries.get(i)[0]);
            bb.putLong(base + 8, dynEntries.get(i)[1]);
        }

        if (includeSectionHeaders) {
            // Section 0: SHT_NULL
            // Section 1: SHT_DYNSYM (sh_link = 2)
            int s1 = shoff + 64;
            bb.putInt(s1 + 4, 11); // SHT_DYNSYM
            bb.putLong(s1 + 16, dynsymOff);
            bb.putLong(s1 + 24, dynsymOff);
            bb.putLong(s1 + 32, dynsymSize);
            bb.putInt(s1 + 40, 2); // sh_link -> .dynstr
            bb.putLong(s1 + 56, 24L);

            // Section 2: SHT_STRTAB (.dynstr)
            int s2 = shoff + 128;
            bb.putInt(s2 + 4, 3); // SHT_STRTAB
            bb.putLong(s2 + 16, dynstrOff);
            bb.putLong(s2 + 24, dynstrOff);
            bb.putLong(s2 + 32, dynstrSize);

            if (includeInitArray) {
                int s3 = shoff + 192;
                bb.putInt(s3 + 4, 14); // SHT_INIT_ARRAY
                bb.putLong(s3 + 16, initArrayOff);
                bb.putLong(s3 + 24, initArrayOff);
                bb.putLong(s3 + 32, initArraySize);
                bb.putLong(s3 + 56, 8L);
            }
        }
        return out;
    }

    private static int align16(int val) {
        return (val + 15) & ~15;
    }
}
