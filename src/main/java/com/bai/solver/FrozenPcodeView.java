package com.bai.solver;

import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.util.GlobalState;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * Lazy per-run immutable cache of Raw P-code lifted via {@link Instruction#getPcode(boolean) Instruction.getPcode(true)}.
 * Guarantees {@code PcodeVisitor} and {@code ConstraintSolver} observe the exact same frozen {@link PcodeOp} slice
 * and stable {@link NativeInstrId} / {@link NativeOpId} identities.
 */
public final class FrozenPcodeView {

    /**
     * Immutable frozen Raw P-code slice for a single machine instruction.
     */
    public static final class FrozenInstructionOps {

        private final Address address;
        private final NativeInstrId instrId;
        private final PcodeOp[] ops;
        private final NativeOpId[] opIds;
        private final List<PcodeOp> opList;
        private final List<NativeOpId> opIdList;

        private FrozenInstructionOps(Address address, NativeInstrId instrId, PcodeOp[] rawOps) {
            this.address = Objects.requireNonNull(address, "address");
            this.instrId = Objects.requireNonNull(instrId, "instrId");
            List<PcodeOp> cleaned = new ArrayList<>(rawOps == null ? 0 : rawOps.length);
            if (rawOps != null) {
                for (PcodeOp op : rawOps) {
                    if (op != null) {
                        cleaned.add(op);
                    }
                }
            }
            this.ops = cleaned.toArray(PcodeOp[]::new);
            this.opIds = new NativeOpId[this.ops.length];
            for (int i = 0; i < this.ops.length; i++) {
                this.opIds[i] = new NativeOpId(instrId.space(), instrId.instrOffsetHex(), i);
            }
            this.opList = List.of(this.ops);
            this.opIdList = List.of(this.opIds);
        }

        /**
         * Returns the instruction address.
         */
        public Address address() {
            return address;
        }

        /**
         * Returns the canonical {@link NativeInstrId} for this instruction.
         */
        public NativeInstrId instrId() {
            return instrId;
        }

        /**
         * Returns the number of frozen Raw P-code operations.
         */
        public int opCount() {
            return ops.length;
        }

        /**
         * Returns {@code true} if the instruction produced zero Raw P-code operations.
         */
        public boolean isEmpty() {
            return ops.length == 0;
        }

        /**
         * Returns the Raw P-code operation at 0-based {@code opOrdinal}.
         */
        public PcodeOp op(int opOrdinal) {
            return ops[opOrdinal];
        }

        /**
         * Returns the canonical {@link NativeOpId} at 0-based {@code opOrdinal}.
         */
        public NativeOpId opId(int opOrdinal) {
            return opIds[opOrdinal];
        }

        /**
         * Returns a defensive copy of the frozen {@link PcodeOp} array.
         */
        public PcodeOp[] ops() {
            return ops.clone();
        }

        /**
         * Returns a defensive copy of the frozen {@link NativeOpId} array.
         */
        public NativeOpId[] opIds() {
            return opIds.clone();
        }

        /**
         * Returns an unmodifiable list view of the frozen {@link PcodeOp}s.
         */
        public List<PcodeOp> opList() {
            return opList;
        }

        /**
         * Returns an unmodifiable list view of the frozen {@link NativeOpId}s.
         */
        public List<NativeOpId> opIdList() {
            return opIdList;
        }
    }

    private final Function<Address, Instruction> instructionLookup;
    private final ConcurrentHashMap<Address, Optional<FrozenInstructionOps>> cache = new ConcurrentHashMap<>();

    /**
     * Creates a view backed lazily by {@link GlobalState#flatAPI}.
     */
    public FrozenPcodeView() {
        this(address -> GlobalState.flatAPI != null ? GlobalState.flatAPI.getInstructionAt(address) : null);
    }

    /**
     * Creates a view backed by the supplied {@link FlatProgramAPI}.
     */
    public FrozenPcodeView(FlatProgramAPI flatAPI) {
        this(Objects.requireNonNull(flatAPI, "flatAPI")::getInstructionAt);
    }

    /**
     * Creates a view backed by the supplied {@link Program} listing.
     */
    public FrozenPcodeView(Program program) {
        this(Objects.requireNonNull(program, "program").getListing()::getInstructionAt);
    }

    /**
     * Creates a view backed by an explicit instruction lookup function.
     */
    public FrozenPcodeView(Function<Address, Instruction> instructionLookup) {
        this.instructionLookup = Objects.requireNonNull(instructionLookup, "instructionLookup");
    }

    /**
     * Computes the canonical {@link NativeInstrId} for a machine address.
     */
    public static NativeInstrId nativeInstrId(Address address) {
        Objects.requireNonNull(address, "address");
        AddressSpace spaceObj = address.getAddressSpace();
        String space = (spaceObj != null && spaceObj.getName() != null && !spaceObj.getName().isBlank())
                ? spaceObj.getName()
                : "ram";
        String offsetHex = "0x" + Long.toHexString(address.getOffset());
        return new NativeInstrId(space, offsetHex);
    }

    /**
     * Computes the canonical {@link NativeOpId} for a machine address and 0-based P-code op ordinal.
     */
    public static NativeOpId nativeOpId(Address address, int opOrdinal) {
        NativeInstrId instrId = nativeInstrId(address);
        return new NativeOpId(instrId.space(), instrId.instrOffsetHex(), opOrdinal);
    }

    /**
     * Returns the frozen Raw P-code slice for {@code address}, lifting via {@code Instruction.getPcode(true)}
     * at most once per address, or {@code null} if no instruction exists at {@code address}.
     */
    public FrozenInstructionOps get(Address address) {
        return getOptional(address).orElse(null);
    }

    /**
     * Returns the frozen Raw P-code slice for {@code address}, or empty if no instruction exists at {@code address}.
     */
    public Optional<FrozenInstructionOps> getOptional(Address address) {
        if (address == null) {
            return Optional.empty();
        }
        return cache.computeIfAbsent(address, this::loadInstruction);
    }

    private Optional<FrozenInstructionOps> loadInstruction(Address address) {
        Instruction inst = instructionLookup.apply(address);
        if (inst == null) {
            return Optional.empty();
        }
        PcodeOp[] rawOps = inst.getPcode(true);
        return Optional.of(new FrozenInstructionOps(address, nativeInstrId(address), rawOps));
    }

    /**
     * Returns the frozen {@link PcodeOp} at {@code (address, opOrdinal)}, or {@code null} if absent or out of bounds.
     */
    public PcodeOp getOp(Address address, int opOrdinal) {
        FrozenInstructionOps frozen = get(address);
        if (frozen == null || opOrdinal < 0 || opOrdinal >= frozen.opCount()) {
            return null;
        }
        return frozen.op(opOrdinal);
    }

    /**
     * Returns the frozen {@link NativeOpId} at {@code (address, opOrdinal)}, or {@code null} if absent or out of bounds.
     */
    public NativeOpId getOpId(Address address, int opOrdinal) {
        FrozenInstructionOps frozen = get(address);
        if (frozen == null || opOrdinal < 0 || opOrdinal >= frozen.opCount()) {
            return null;
        }
        return frozen.opId(opOrdinal);
    }

    /**
     * Returns {@code true} if an instruction at {@code address} has already been lifted and cached.
     */
    public boolean containsAddress(Address address) {
        if (address == null) {
            return false;
        }
        Optional<FrozenInstructionOps> entry = cache.get(address);
        return entry != null && entry.isPresent();
    }

    /**
     * Returns the number of cached instructions (excluding negative miss entries).
     */
    public int size() {
        int count = 0;
        for (Optional<FrozenInstructionOps> entry : cache.values()) {
            if (entry.isPresent()) {
                count++;
            }
        }
        return count;
    }

    /**
     * Returns an unmodifiable snapshot of all currently cached {@link FrozenInstructionOps} keyed by address.
     */
    public java.util.Map<Address, FrozenInstructionOps> cachedInstructions() {
        java.util.Map<Address, FrozenInstructionOps> snapshot = new java.util.LinkedHashMap<>();
        List<Address> sorted = new ArrayList<>();
        for (java.util.Map.Entry<Address, Optional<FrozenInstructionOps>> entry : cache.entrySet()) {
            if (entry.getValue().isPresent()) {
                sorted.add(entry.getKey());
            }
        }
        Collections.sort(sorted);
        for (Address addr : sorted) {
            Optional<FrozenInstructionOps> entry = cache.get(addr);
            if (entry != null && entry.isPresent()) {
                snapshot.put(addr, entry.get());
            }
        }
        return Collections.unmodifiableMap(snapshot);
    }
}
