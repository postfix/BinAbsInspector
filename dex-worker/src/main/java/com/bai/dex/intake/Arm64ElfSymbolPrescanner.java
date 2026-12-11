package com.bai.dex.intake;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Parity-verified ELF64 AArch64 {@code PT_DYNAMIC}/{@code SHT_DYNSYM} pre-scanner (§4.1 step 2).
 *
 * <p>Sole owner of {@code NON_JNI_SUPPORT_LIBRARY} skipping over an {@code arm64-v8a} {@code .so}
 * channel with zero disassembly. Fails open to {@code Container 2} on any discrepancy, missing
 * section headers, non-zero {@code DT_INIT}, init-array/dynamic mismatch, or parse anomaly.
 */
public final class Arm64ElfSymbolPrescanner {

    private static final int ELF_HEADER_SIZE = 64;
    private static final int PHDR_SIZE = 56;
    private static final int SHDR_SIZE = 64;
    private static final int DYN_ENTRY_SIZE = 16;
    private static final int SYM_ENTRY_SIZE = 24;
    private static final int MAX_SYMBOLS = 262_144;
    private static final int MAX_SYMBOL_NAME_READ_BYTES = 32;
    private static final int MAX_PHDRS = 4096;
    private static final int MAX_SHDRS = 4096;
    private static final int MAX_DYN_ENTRIES = 65_536;

    private static final int EI_CLASS = 4;
    private static final int EI_DATA = 5;
    private static final int ELFCLASS64 = 2;
    private static final int ELFDATA2LSB = 1;
    private static final int ET_DYN = 3;
    private static final int EM_AARCH64 = 183;

    private static final int PT_LOAD = 1;
    private static final int PT_DYNAMIC = 2;

    private static final int SHT_STRTAB = 3;
    private static final int SHT_DYNSYM = 11;
    private static final int SHT_INIT_ARRAY = 14;
    private static final int SHT_PREINIT_ARRAY = 16;

    private static final long DT_NULL = 0L;
    private static final long DT_STRTAB = 5L;
    private static final long DT_SYMTAB = 6L;
    private static final long DT_STRSZ = 10L;
    private static final long DT_SYMENT = 11L;
    private static final long DT_INIT = 12L;
    private static final long DT_INIT_ARRAY = 25L;
    private static final long DT_INIT_ARRAYSZ = 27L;
    private static final long DT_PREINIT_ARRAY = 32L;
    private static final long DT_PREINIT_ARRAYSZ = 33L;

    private static final int SHN_UNDEF = 0;

    /**
     * Result of scanning one {@code arm64-v8a} {@code .so} file or channel.
     */
    public record ScanResult(boolean nonJniSupportLibrary, String reason) {
    }

    private record PtLoad(long offset, long vaddr, long filesz) {
    }

    private record Shdr(int type, long addr, long offset, long size, int link, long entsize) {
    }

    /**
     * Scans an extracted {@code .so} path. Never throws on malformed ELF data (fails open).
     */
    public ScanResult scan(Path soPath) {
        Objects.requireNonNull(soPath, "soPath");
        try (SeekableByteChannel channel = Files.newByteChannel(soPath, StandardOpenOption.READ)) {
            return scan(channel);
        } catch (IOException e) {
            return new ScanResult(false, "I/O error opening shared library: " + e.getMessage());
        }
    }

    /**
     * Scans an open {@link SeekableByteChannel}. Fails open on any parse anomaly or discrepancy.
     */
    public ScanResult scan(SeekableByteChannel channel) {
        Objects.requireNonNull(channel, "channel");
        try {
            long fileSize = channel.size();
            if (fileSize < ELF_HEADER_SIZE) {
                return failOpen("File smaller than ELF64 header");
            }

            ByteBuffer ehdr = readFully(channel, 0L, ELF_HEADER_SIZE);
            if (ehdr.get(0) != 0x7F || ehdr.get(1) != 'E' || ehdr.get(2) != 'L' || ehdr.get(3) != 'F') {
                return failOpen("Invalid ELF magic");
            }
            if ((ehdr.get(EI_CLASS) & 0xFF) != ELFCLASS64 || (ehdr.get(EI_DATA) & 0xFF) != ELFDATA2LSB) {
                return failOpen("Not ELF64 little-endian");
            }
            int eType = Short.toUnsignedInt(ehdr.getShort(16));
            int eMachine = Short.toUnsignedInt(ehdr.getShort(18));
            if (eType != ET_DYN || eMachine != EM_AARCH64) {
                return failOpen("Not AArch64 ET_DYN");
            }

            long ePhoff = ehdr.getLong(32);
            long eShoff = ehdr.getLong(40);
            int ePhentsize = Short.toUnsignedInt(ehdr.getShort(54));
            int ePhnum = Short.toUnsignedInt(ehdr.getShort(56));
            int eShentsize = Short.toUnsignedInt(ehdr.getShort(58));
            int eShnum = Short.toUnsignedInt(ehdr.getShort(60));

            if (ePhoff <= 0 || ePhentsize != PHDR_SIZE || ePhnum <= 0 || ePhnum > MAX_PHDRS) {
                return failOpen("Missing or invalid program headers");
            }
            if (eShoff <= 0 || eShentsize != SHDR_SIZE || eShnum <= 0 || eShnum > MAX_SHDRS) {
                return failOpen("Missing or stripped section headers");
            }
            if (!inBounds(ePhoff, (long) ePhnum * PHDR_SIZE, fileSize)
                    || !inBounds(eShoff, (long) eShnum * SHDR_SIZE, fileSize)) {
                return failOpen("Program or section header table exceeds file bounds");
            }

            List<PtLoad> ptLoads = new ArrayList<>();
            long ptDynOffset = -1L;
            long ptDynFilesz = -1L;
            int ptDynCount = 0;

            ByteBuffer phdrsBuf = readFully(channel, ePhoff, ePhnum * PHDR_SIZE);
            for (int i = 0; i < ePhnum; i++) {
                int base = i * PHDR_SIZE;
                int pType = phdrsBuf.getInt(base);
                long pOffset = phdrsBuf.getLong(base + 8);
                long pVaddr = phdrsBuf.getLong(base + 16);
                long pFilesz = phdrsBuf.getLong(base + 32);
                if (pType == PT_LOAD) {
                    if (pOffset < 0 || pFilesz < 0 || !inBounds(pOffset, pFilesz, fileSize)) {
                        return failOpen("PT_LOAD exceeds file bounds");
                    }
                    ptLoads.add(new PtLoad(pOffset, pVaddr, pFilesz));
                } else if (pType == PT_DYNAMIC) {
                    ptDynCount++;
                    ptDynOffset = pOffset;
                    ptDynFilesz = pFilesz;
                }
            }
            if (ptLoads.isEmpty() || ptDynCount != 1
                    || ptDynOffset < 0 || ptDynFilesz <= 0
                    || ptDynFilesz % DYN_ENTRY_SIZE != 0
                    || !inBounds(ptDynOffset, ptDynFilesz, fileSize)) {
                return failOpen("Missing or malformed PT_DYNAMIC/PT_LOAD");
            }

            List<Shdr> shdrs = new ArrayList<>(eShnum);
            Shdr dynsym = null;
            int dynsymCount = 0;
            List<Shdr> initArrays = new ArrayList<>();
            List<Shdr> preinitArrays = new ArrayList<>();

            ByteBuffer shdrsBuf = readFully(channel, eShoff, eShnum * SHDR_SIZE);
            for (int i = 0; i < eShnum; i++) {
                int base = i * SHDR_SIZE;
                int shType = shdrsBuf.getInt(base + 4);
                long shAddr = shdrsBuf.getLong(base + 16);
                long shOffset = shdrsBuf.getLong(base + 24);
                long shSize = shdrsBuf.getLong(base + 32);
                int shLink = shdrsBuf.getInt(base + 40);
                long shEntsize = shdrsBuf.getLong(base + 56);
                Shdr shdr = new Shdr(shType, shAddr, shOffset, shSize, shLink, shEntsize);
                shdrs.add(shdr);
                if (shType == SHT_DYNSYM) {
                    dynsymCount++;
                    dynsym = shdr;
                } else if (shType == SHT_INIT_ARRAY) {
                    initArrays.add(shdr);
                } else if (shType == SHT_PREINIT_ARRAY) {
                    preinitArrays.add(shdr);
                }
            }

            if (dynsymCount != 1 || dynsym == null) {
                return failOpen("Missing or duplicate SHT_DYNSYM");
            }
            if (dynsym.entsize() != SYM_ENTRY_SIZE
                    || dynsym.size() < 0
                    || dynsym.size() % SYM_ENTRY_SIZE != 0
                    || !inBounds(dynsym.offset(), dynsym.size(), fileSize)) {
                return failOpen("Malformed SHT_DYNSYM geometry");
            }
            long symbolCount = dynsym.size() / SYM_ENTRY_SIZE;
            if (symbolCount > MAX_SYMBOLS) {
                return failOpen("SHT_DYNSYM symbol count exceeds cap: " + symbolCount);
            }
            if (dynsym.link() <= 0 || dynsym.link() >= shdrs.size()) {
                return failOpen("Invalid SHT_DYNSYM sh_link");
            }
            Shdr dynstr = shdrs.get(dynsym.link());
            if (dynstr.type() != SHT_STRTAB
                    || dynstr.size() < 0
                    || !inBounds(dynstr.offset(), dynstr.size(), fileSize)) {
                return failOpen("Linked .dynstr is not valid SHT_STRTAB");
            }

            // Parse PT_DYNAMIC and verify parity against SHT_DYNSYM / .dynstr / init arrays
            long dynEntryCountLong = ptDynFilesz / DYN_ENTRY_SIZE;
            if (dynEntryCountLong > MAX_DYN_ENTRIES) {
                return failOpen("PT_DYNAMIC entry count exceeds cap");
            }
            ByteBuffer dynBuf = readFully(channel, ptDynOffset, (int) ptDynFilesz);

            Long dtSymtab = null;
            Long dtStrtab = null;
            Long dtStrsz = null;
            Long dtSyment = null;
            Long dtInit = null;
            Long dtInitArray = null;
            Long dtInitArraySz = null;
            Long dtPreinitArray = null;
            Long dtPreinitArraySz = null;

            for (int i = 0; i < dynEntryCountLong; i++) {
                int base = i * DYN_ENTRY_SIZE;
                long dTag = dynBuf.getLong(base);
                long dVal = dynBuf.getLong(base + 8);
                if (dTag == DT_NULL) {
                    break;
                }
                if (dTag == DT_SYMTAB) {
                    dtSymtab = dVal;
                } else if (dTag == DT_STRTAB) {
                    dtStrtab = dVal;
                } else if (dTag == DT_STRSZ) {
                    dtStrsz = dVal;
                } else if (dTag == DT_SYMENT) {
                    dtSyment = dVal;
                } else if (dTag == DT_INIT) {
                    dtInit = dVal;
                } else if (dTag == DT_INIT_ARRAY) {
                    dtInitArray = dVal;
                } else if (dTag == DT_INIT_ARRAYSZ) {
                    dtInitArraySz = dVal;
                } else if (dTag == DT_PREINIT_ARRAY) {
                    dtPreinitArray = dVal;
                } else if (dTag == DT_PREINIT_ARRAYSZ) {
                    dtPreinitArraySz = dVal;
                }
            }

            if (dtSymtab == null || dtStrtab == null || dtStrsz == null || dtSyment == null) {
                return failOpen("PT_DYNAMIC missing required symbol/string table tags");
            }
            if (dtSyment != SYM_ENTRY_SIZE || dtStrsz != dynstr.size()) {
                return failOpen("PT_DYNAMIC DT_SYMENT or DT_STRSZ mismatch");
            }
            Long mappedSymtab = vaddrToFileOffset(ptLoads, dtSymtab);
            Long mappedStrtab = vaddrToFileOffset(ptLoads, dtStrtab);
            if (mappedSymtab == null || mappedSymtab != dynsym.offset()
                    || mappedStrtab == null || mappedStrtab != dynstr.offset()) {
                return failOpen("PT_DYNAMIC DT_SYMTAB/DT_STRTAB mismatch with section offsets");
            }
            if (dtInit != null && dtInit != 0L) {
                return failOpen("Non-zero DT_INIT present");
            }

            if (!verifyInitArrayParity(
                    ptLoads, fileSize, dtInitArray, dtInitArraySz, initArrays)) {
                return failOpen("DT_INIT_ARRAY / SHT_INIT_ARRAY parity mismatch");
            }
            if (!verifyInitArrayParity(
                    ptLoads, fileSize, dtPreinitArray, dtPreinitArraySz, preinitArrays)) {
                return failOpen("DT_PREINIT_ARRAY / SHT_PREINIT_ARRAY parity mismatch");
            }

            boolean hasNonEmptyInitArray =
                    hasNonEmptySection(initArrays) || hasNonEmptySection(preinitArrays);

            // Stream dynamic symbols; read at most 32 bytes per symbol name from .dynstr
            ByteBuffer symBuf = readFully(channel, dynsym.offset(), (int) dynsym.size());
            ByteBuffer nameScratch = ByteBuffer.allocate(MAX_SYMBOL_NAME_READ_BYTES);
            for (int i = 0; i < symbolCount; i++) {
                int base = i * SYM_ENTRY_SIZE;
                long stName = Integer.toUnsignedLong(symBuf.getInt(base));
                int stShndx = Short.toUnsignedInt(symBuf.getShort(base + 6));
                if (stName >= dynstr.size()) {
                    return failOpen("Symbol st_name out of .dynstr bounds");
                }

                String prefixName = readBoundedCString(channel, dynstr, stName, nameScratch);
                if (stShndx != SHN_UNDEF) {
                    if (prefixName.startsWith("Java_") || "JNI_OnLoad".equals(prefixName)) {
                        return new ScanResult(false, "Defined JNI symbol detected: " + prefixName);
                    }
                } else if (hasNonEmptyInitArray) {
                    if ("JNI_GetCreatedJavaVMs".equals(prefixName)
                            || "dlsym".equals(prefixName)
                            || "dlopen".equals(prefixName)) {
                        return new ScanResult(
                                false,
                                "Non-empty init-array paired with undefined symbol: " + prefixName);
                    }
                }
            }

            return new ScanResult(
                    true,
                    "Parity-verified ELF64 scan confirmed zero JNI symbols and zero init-array JNI/dlopen hooks");
        } catch (IOException | RuntimeException e) {
            return failOpen("ELF64 parse anomaly: " + e.getMessage());
        }
    }

    private static ScanResult failOpen(String reason) {
        return new ScanResult(false, reason);
    }

    private static boolean hasNonEmptySection(List<Shdr> sections) {
        for (Shdr sh : sections) {
            if (sh.size() > 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean verifyInitArrayParity(
            List<PtLoad> ptLoads,
            long fileSize,
            Long dtAddr,
            Long dtSize,
            List<Shdr> sections) {
        if (sections.size() > 1) {
            return false;
        }
        boolean hasNonEmptyDyn = (dtSize != null && dtSize > 0) || (dtAddr != null && dtSize == null);
        if (dtSize != null && dtSize < 0) {
            return false;
        }
        if (sections.isEmpty()) {
            return !hasNonEmptyDyn && (dtAddr == null || dtAddr == 0L);
        }
        Shdr sec = sections.get(0);
        if (sec.size() < 0 || !inBounds(sec.offset(), sec.size(), fileSize)) {
            return false;
        }
        if (sec.size() == 0) {
            return dtSize == null || dtSize == 0L;
        }
        if (dtAddr == null || dtSize == null || dtSize != sec.size()) {
            return false;
        }
        Long mapped = vaddrToFileOffset(ptLoads, dtAddr);
        return mapped != null && mapped == sec.offset();
    }

    private static Long vaddrToFileOffset(List<PtLoad> ptLoads, long vaddr) {
        for (PtLoad seg : ptLoads) {
            long delta = vaddr - seg.vaddr();
            if (delta >= 0 && delta < seg.filesz()) {
                return seg.offset() + delta;
            }
        }
        return null;
    }

    private static boolean inBounds(long offset, long length, long fileSize) {
        return offset >= 0 && length >= 0 && offset <= fileSize - length;
    }

    private static ByteBuffer readFully(SeekableByteChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(length);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        channel.position(offset);
        while (buf.hasRemaining()) {
            int n = channel.read(buf);
            if (n < 0) {
                throw new IOException("Unexpected EOF at offset " + offset);
            }
        }
        buf.flip();
        return buf;
    }

    private static String readBoundedCString(
            SeekableByteChannel channel,
            Shdr dynstr,
            long stName,
            ByteBuffer scratch)
            throws IOException {
        long remaining = dynstr.size() - stName;
        int toRead = (int) Math.min(MAX_SYMBOL_NAME_READ_BYTES, remaining);
        scratch.clear();
        scratch.limit(toRead);
        channel.position(dynstr.offset() + stName);
        while (scratch.hasRemaining()) {
            int n = channel.read(scratch);
            if (n < 0) {
                throw new IOException("Unexpected EOF reading .dynstr");
            }
        }
        byte[] arr = scratch.array();
        int len = 0;
        while (len < toRead && arr[len] != 0) {
            len++;
        }
        return new String(arr, 0, len, StandardCharsets.US_ASCII);
    }
}
