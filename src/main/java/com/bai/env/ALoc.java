package com.bai.env;

import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.RegionBase;
import com.bai.env.region.Unique;
import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Abstract Location **/
public class ALoc implements Comparable<ALoc> {

    /**
     * Deterministic total order over {@link RegionBase} instances using region kind and stable identity
     * (never {@code hashCode()}).
     */
    public static final Comparator<RegionBase> REGION_COMPARATOR = (r1, r2) -> {
        if (r1 == r2 || Objects.equals(r1, r2)) {
            return 0;
        }
        if (r1 == null) {
            return -1;
        }
        if (r2 == null) {
            return 1;
        }
        int kindCmp = Integer.compare(r1.getKind(), r2.getKind());
        if (kindCmp != 0) {
            return kindCmp;
        }
        if (r1 instanceof Local l1 && r2 instanceof Local l2) {
            int fnCmp = compareFunctions(l1.getFunction(), l2.getFunction());
            if (fnCmp != 0) {
                return fnCmp;
            }
        } else if (r1 instanceof Heap h1 && r2 instanceof Heap h2) {
            int addrCmp = compareAddresses(h1.getAllocAddress(), h2.getAllocAddress());
            if (addrCmp != 0) {
                return addrCmp;
            }
            int ctxCmp = compareContexts(h1.getContext(), h2.getContext());
            if (ctxCmp != 0) {
                return ctxCmp;
            }
            int validCmp = Boolean.compare(h1.isValid(), h2.isValid());
            if (validCmp != 0) {
                return validCmp;
            }
        } else if (r1 instanceof External e1 && r2 instanceof External e2) {
            int symCmp = compareStrings(e1.getSymbolName(), e2.getSymbolName());
            if (symCmp != 0) {
                return symCmp;
            }
        }
        return Long.compare(r1.getInstanceId(), r2.getInstanceId());
    };

    protected RegionBase region;

    protected long begin;

    protected int len;

    private static final Map<ALoc, ALoc> pool = new HashMap<>();

    /**
     * Constructor of ALoc
     * @param region Region
     * @param begin byte offset
     * @param len len > 0, length of bytes
     */
    private ALoc(RegionBase region, long begin, int len) {
        this.region = Objects.requireNonNull(region, "region");
        if (len <= 0) {
            throw new IllegalArgumentException("ALoc length must be > 0, got: " + len);
        }
        this.begin = begin;
        this.len = len;
    }

    /**
     * Getter for the region of ALoc
     */
    public RegionBase getRegion() {
        return region;
    }

    /**
     * Getter for the length of ALoc
     */
    public int getLen() {
        return len;
    }

    /**
     * Getter for the begin offset inside the region of ALoc
     */
    public long getBegin() {
        return begin;
    }

    /**
     * Wrapper for factory method of ALoc
     */
    public static ALoc getALoc(RegionBase region, long begin, long len) {
        return getALoc(region, begin, (int) len);
    }

    /**
     * Factory method for creating ALoc
     * @param region Region for this ALoc
     * @param begin begin offset inside the above region for this ALoc
     * @param len length for this ALOc
     * @return Created ALoc
     */
    public static ALoc getALoc(RegionBase region, long begin, int len) {
        ALoc newALoc = new ALoc(region, begin, len);
        ALoc oldALoc = pool.get(newALoc);
        if (oldALoc == null) {
            pool.put(newALoc, newALoc);
            return newALoc;
        }
        return oldALoc;
    }

    /**
     * Create ALoc from Ghidra's Varnode. 
     * @param varnode Ghidra's varnode describing a variable. Constant varnode is not accepted
     * @return Corresponding ALoc
     */
    public static ALoc getALoc(Varnode varnode) {
        if (varnode.isRegister()) {
            return getALoc(Reg.getInstance(), varnode.getOffset(), varnode.getSize());
        }
        if (varnode.isAddress()) {
            return getALoc(Global.getInstance(), varnode.getOffset(), varnode.getSize());
        }
        if (varnode.isUnique()) {
            return getALoc(Unique.getInstance(), varnode.getOffset(), varnode.getSize());
        }
        return null;
    }

    /**
     * Get ALoc for stack pointer register
     */
    public static ALoc getSPALoc() {
        return ALoc.getALoc(Reg.getInstance(), GlobalState.arch.getSpIndex(), GlobalState.arch.getDefaultPointerSize());
    }


    /**
     * @hidden
     * @deprecated Ugly method, to be changed
     */
    @Deprecated
    public static List<ALoc> getStackALocs(Varnode varnode, AbsEnv absEnv) {
        List<ALoc> res = new ArrayList<>();
        ALoc spALoc = ALoc.getSPALoc();
        KSet spKSet = absEnv.get(spALoc);
        if (!spKSet.isNormal()) {
            return res;
        }
        for (AbsVal spAbsVal : spKSet) {
            ALoc tmp = getALoc(spAbsVal.getRegion(), spAbsVal.getValue() + varnode.getOffset(), varnode.getSize());
            res.add(tmp);
        }
        return res;
    }

    /**
     * @hidden
     */
    public static void resetPool() {
        pool.clear();
    }

    /**
     * Check if this ALoc will exactly overlap other ALoc.
     * exactly overlap:
     * <pre>
     * {@code
     * AAAAAAAA <- old ALoc
     * BBBBBBBB <- this ALoc
     * }
     * </pre>
     * @param old ALoc
     * @return true if exactly overlapped, false otherwise.
     */
    protected boolean isExactly(ALoc old) {
        return begin == old.begin && len == old.len;
    }

    /**
     * Check if this ALoc will partially overlap other ALoc from left size.
     * left partially overlap:
     * <pre>
     * {@code
     * ----AAAAAAAA <- old ALoc
     * BBBBBBBB---- <- this ALoc
     * }
     * </pre>
     * @param old ALoc
     * @return true if partially overlapped from left size, false otherwise.
     */
    protected boolean isLeftPartialOverlap(ALoc old) {
        long end = begin + len;
        long oldEnd = old.begin + old.len;
        return begin < old.begin && end > old.begin && end < oldEnd;
    }

    /**
     * Check if this ALoc will partially overlap other ALoc from right size.
     * right partially overlap:
     * <pre>
     * {@code
     * AAAAAAAA---- <- old ALoc
     * ----BBBBBBBB <- this ALoc
     * }
     * </pre>
     * @param old ALoc
     * @return true if partially overlapped from right size, false otherwise.
     */
    protected boolean isRightPartialOverlap(ALoc old) {
        long end = begin + len;
        long oldEnd = old.begin + old.len;
        return old.begin < begin && oldEnd > begin && oldEnd < end;
    }

    /**
     * Check if this ALoc will fully overlap other ALoc.
     * fully overlap:
     * <pre>
     * {@code
     * 1.
     * ----AAAA---- <- old ALoc
     * BBBBBBBBBBBB <- this ALoc
     * 2.
     * ----AAAAAAAA <- old ALoc
     * BBBBBBBBBBBB <- this ALoc
     * 3.
     * AAAAAAAA---- <- old ALoc
     * BBBBBBBBBBBB <- this ALoc
     * }
     * </pre>
     * @param old ALoc
     * @return true if fully overlapped, false otherwise.
     */
    protected boolean isFullyOverlap(ALoc old) {
        long end = begin + len;
        long oldEnd = old.begin + old.len;
        if (begin == old.begin && len == old.len) {
            return false;
        }
        return begin <= old.begin && end >= oldEnd;
    }

    /**
     * Check if this ALoc will overlap subset of other ALoc.
     * subset overlap:
     * <pre>
     * {@code
     * 1.
     * AAAAAAAAAAAA <- old ALoc
     * ----BBBB---- <- this ALoc
     * 2.
     * AAAAAAAAAAAA <- old ALoc
     * ----BBBBBBBB <- this ALoc
     * 3.
     * AAAAAAAAAAAA <- old ALoc
     * BBBBBBBB---- <- this ALoc
     * }
     * </pre>
     * @param old ALoc
     * @return true if overlap subset, false otherwise.
     */
    protected boolean isSubsetOverlap(ALoc old) {
        long end = begin + len;
        long oldEnd = old.begin + old.len;
        if (begin == old.begin && len == old.len) {
            return false;
        }
        return old.begin <= begin && oldEnd >= end;
    }

    /**
     * Check if this ALoc is PC register or not
     */
    public boolean isPC() {
        return region == Reg.getInstance() && begin == GlobalState.arch.getPcIndex();
    }

    /**
     * Check if this ALoc is SP register or not
     */
    public boolean isSP() {
        return region == Reg.getInstance() && begin == GlobalState.arch.getSpIndex();
    }

    /**
     * Check if this ALoc is one of flag registers or not
     */
    public boolean isFlag() {
        if (region != Reg.getInstance()) {
            return false;
        }
        return Arrays.stream(GlobalState.arch.getFlagIndexes()).anyMatch(idx -> idx == begin);
    }

    /**
     * Check if this ALoc reprensents a readable global address or not
     */
    public boolean isGlobalReadable() {
        if (!region.isGlobal() || GlobalState.flatAPI == null) {
            return false;
        }
        Address address = GlobalState.flatAPI.toAddr(begin);
        if (address == null) {
            return false;
        }
        MemoryBlock memoryBlock = GlobalState.flatAPI.getMemoryBlock(address);
        if (memoryBlock == null) {
            return false;
        }
        return memoryBlock.isRead();
    }

    /**
     * Check if this ALoc reprensents a writable global address or not
     */
    public boolean isGlobalWritable() {
        if (!region.isGlobal() || GlobalState.flatAPI == null) {
            return false;
        }
        Address address = GlobalState.flatAPI.toAddr(begin);
        if (address == null) {
            return false;
        }
        MemoryBlock memoryBlock = GlobalState.flatAPI.getMemoryBlock(address);
        if (memoryBlock == null) {
            return false;
        }
        return memoryBlock.isWrite();
    }

    /**
     * @hidden
     */
    @Override
    public int compareTo(ALoc rhs) {
        if (this.region.equals(rhs.region)) {
            long begin1 = this.begin;
            long end1 = this.begin + this.len;
            long begin2 = rhs.begin;
            long end2 = rhs.begin + rhs.len;
            if (end1 <= begin2) {
                return -1;
            } else if (end2 <= begin1) {
                return 1;
            } else {
                return 0;
            }
        }
        return REGION_COMPARATOR.compare(this.region, rhs.region);
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        return Objects.hash(region, begin, len);
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object rhs) {
        if (this == rhs) {
            return true;
        }
        if (rhs instanceof ALoc other) {
            return this.region.equals(other.region) && this.begin == other.begin && this.len == other.len;
        }
        return false;
    }

    /**
     * @hidden
     */
    @Override
    public String toString() {
        if (region.isReg()) {
            if (GlobalState.currentProgram != null && GlobalState.flatAPI != null) {
                Register register = GlobalState.currentProgram.getLanguage()
                        .getRegister(GlobalState.flatAPI.getAddressFactory().getRegisterSpace(), begin, len);
                if (register != null) {
                    return register.toString();
                }
            }
            return "UNKNOWN_REG[" + Long.toHexString(begin) + "h," + Long.toHexString(begin + len) + "h]";
        } else {
            return region.toString() + "[" + Long.toHexString(begin) + "h," + Long.toHexString(begin + len) + "h]";
        }
    }

    private static int compareFunctions(Function f1, Function f2) {
        if (f1 == f2 || Objects.equals(f1, f2)) {
            return 0;
        }
        if (f1 == null) {
            return -1;
        }
        if (f2 == null) {
            return 1;
        }
        int entryCmp = compareAddresses(f1.getEntryPoint(), f2.getEntryPoint());
        if (entryCmp != 0) {
            return entryCmp;
        }
        return compareStrings(f1.getName(), f2.getName());
    }

    private static int compareContexts(Context c1, Context c2) {
        if (c1 == c2 || Objects.equals(c1, c2)) {
            return 0;
        }
        if (c1 == null) {
            return -1;
        }
        if (c2 == null) {
            return 1;
        }
        int fnCmp = compareFunctions(c1.getFunction(), c2.getFunction());
        if (fnCmp != 0) {
            return fnCmp;
        }
        long[] cs1 = c1.getCallString();
        long[] cs2 = c2.getCallString();
        if (cs1 == null && cs2 == null) {
            return 0;
        }
        if (cs1 == null) {
            return -1;
        }
        if (cs2 == null) {
            return 1;
        }
        return Arrays.compare(cs1, cs2);
    }

    private static int compareAddresses(Address a1, Address a2) {
        if (a1 == a2 || Objects.equals(a1, a2)) {
            return 0;
        }
        if (a1 == null) {
            return -1;
        }
        if (a2 == null) {
            return 1;
        }
        AddressSpace s1 = a1.getAddressSpace();
        AddressSpace s2 = a2.getAddressSpace();
        int spaceCmp = compareStrings(s1 != null ? s1.getName() : null, s2 != null ? s2.getName() : null);
        if (spaceCmp != 0) {
            return spaceCmp;
        }
        int offCmp = Long.compareUnsigned(a1.getOffset(), a2.getOffset());
        if (offCmp != 0) {
            return offCmp;
        }
        return compareStrings(a1.toString(), a2.toString());
    }

    private static int compareStrings(String s1, String s2) {
        if (s1 == s2 || Objects.equals(s1, s2)) {
            return 0;
        }
        if (s1 == null) {
            return -1;
        }
        if (s2 == null) {
            return 1;
        }
        return s1.compareTo(s2);
    }

}