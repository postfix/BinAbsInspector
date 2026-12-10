package com.bai.solver;

import com.bai.contract.StatusEnums.DiagnosticCode;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * Single compiled source of truth for static Raw P-code support classifications across
 * {@code PcodeVisitor} and {@code ConstraintSolver}, keyed by {@link PcodeOp} integer opcodes.
 */
public final class PcodeSupportInventory {

    /**
     * Design-specified §6.1 opcode support category.
     */
    public enum Category {
        EXACT_SUPPORTED(true),
        UNSUPPORTED(false),
        NOT_APPLICABLE(true),
        UNKNOWN(false);

        private final boolean qualified;

        Category(boolean qualified) {
            this.qualified = qualified;
        }

        /**
         * Returns whether this category qualifies for sound evaluation in its target engine component.
         */
        public boolean isQualified() {
            return qualified;
        }
    }

    /**
     * Coarse support level summarizing exact support vs. conservative approximation vs. unsupported.
     */
    public enum SupportLevel {
        SUPPORTED,
        CONSERVATIVE_APPROXIMATED,
        UNSUPPORTED
    }

    /**
     * Immutable classification result for a single {@link PcodeOp} integer opcode.
     */
    public record OpcodeClassification(
            int opcode,
            String mnemonic,
            Category category,
            SupportLevel supportLevel,
            boolean qualified,
            DiagnosticCode diagnosticCode) {
    }

    private static final int[] VISITOR_EXACT_SUPPORTED_OPCODES = {
        PcodeOp.COPY, PcodeOp.LOAD, PcodeOp.STORE,
        PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
        PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN,
        PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
        PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT,
        PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_CARRY, PcodeOp.INT_SCARRY,
        PcodeOp.INT_SBORROW, PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE, PcodeOp.INT_XOR,
        PcodeOp.INT_AND, PcodeOp.INT_OR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT,
        PcodeOp.INT_SRIGHT, PcodeOp.INT_MULT, PcodeOp.INT_DIV, PcodeOp.INT_REM,
        PcodeOp.INT_SDIV, PcodeOp.INT_SREM,
        PcodeOp.BOOL_NEGATE, PcodeOp.BOOL_XOR, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR,
        PcodeOp.PIECE, PcodeOp.SUBPIECE, PcodeOp.POPCOUNT
    };

    private static final int[] SOLVER_EXACT_SUPPORTED_OPCODES = {
        PcodeOp.COPY, PcodeOp.LOAD, PcodeOp.STORE,
        PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
        PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT,
        PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_CARRY, PcodeOp.INT_SCARRY,
        PcodeOp.INT_SBORROW, PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE, PcodeOp.INT_XOR,
        PcodeOp.INT_AND, PcodeOp.INT_OR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT,
        PcodeOp.INT_SRIGHT, PcodeOp.INT_MULT, PcodeOp.INT_DIV, PcodeOp.INT_REM,
        PcodeOp.INT_SDIV, PcodeOp.INT_SREM,
        PcodeOp.BOOL_NEGATE, PcodeOp.BOOL_XOR, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR,
        PcodeOp.PIECE, PcodeOp.SUBPIECE
    };

    private static final int[] COMMON_UNSUPPORTED_OPCODES = {
        PcodeOp.UNIMPLEMENTED,
        PcodeOp.CALLOTHER,
        PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS, PcodeOp.FLOAT_LESSEQUAL,
        PcodeOp.FLOAT_NAN, PcodeOp.FLOAT_ADD, PcodeOp.FLOAT_DIV, PcodeOp.FLOAT_MULT,
        PcodeOp.FLOAT_SUB, PcodeOp.FLOAT_NEG, PcodeOp.FLOAT_ABS, PcodeOp.FLOAT_SQRT,
        PcodeOp.FLOAT_INT2FLOAT, PcodeOp.FLOAT_FLOAT2FLOAT, PcodeOp.FLOAT_TRUNC,
        PcodeOp.FLOAT_CEIL, PcodeOp.FLOAT_FLOOR, PcodeOp.FLOAT_ROUND,
        PcodeOp.SEGMENTOP, PcodeOp.CPOOLREF, PcodeOp.NEW,
        PcodeOp.INSERT, PcodeOp.ZPULL, PcodeOp.SPULL, PcodeOp.LZCOUNT
    };

    private static final int[] SOLVER_ONLY_UNSUPPORTED_OPCODES = {
        PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
        PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN,
        PcodeOp.POPCOUNT
    };

    private static final int[] HIGH_PCODE_NOT_APPLICABLE_OPCODES = {
        PcodeOp.MULTIEQUAL, PcodeOp.INDIRECT, PcodeOp.CAST, PcodeOp.PTRADD, PcodeOp.PTRSUB
    };

    private static final Map<Integer, OpcodeClassification> VISITOR_TABLE = buildVisitorTable();
    private static final Map<Integer, OpcodeClassification> SOLVER_TABLE = buildSolverTable();

    private PcodeSupportInventory() {
    }

    private static Map<Integer, OpcodeClassification> buildVisitorTable() {
        TreeMap<Integer, OpcodeClassification> table = new TreeMap<>();
        for (int op : VISITOR_EXACT_SUPPORTED_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.EXACT_SUPPORTED, SupportLevel.SUPPORTED, true, null));
        }
        for (int op : COMMON_UNSUPPORTED_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.UNSUPPORTED, SupportLevel.UNSUPPORTED, false,
                    DiagnosticCode.UNSUPPORTED_PCODE_OP));
        }
        for (int op : HIGH_PCODE_NOT_APPLICABLE_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.NOT_APPLICABLE, SupportLevel.UNSUPPORTED, true, null));
        }
        return Collections.unmodifiableMap(table);
    }

    private static Map<Integer, OpcodeClassification> buildSolverTable() {
        TreeMap<Integer, OpcodeClassification> table = new TreeMap<>();
        for (int op : SOLVER_EXACT_SUPPORTED_OPCODES) {
            SupportLevel level = (op == PcodeOp.LOAD)
                    ? SupportLevel.CONSERVATIVE_APPROXIMATED
                    : SupportLevel.SUPPORTED;
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.EXACT_SUPPORTED, level, true, null));
        }
        for (int op : COMMON_UNSUPPORTED_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.UNSUPPORTED, SupportLevel.UNSUPPORTED, false,
                    DiagnosticCode.SOLVER_NON_DECISIVE));
        }
        for (int op : SOLVER_ONLY_UNSUPPORTED_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.UNSUPPORTED, SupportLevel.UNSUPPORTED, false,
                    DiagnosticCode.SOLVER_NON_DECISIVE));
        }
        for (int op : HIGH_PCODE_NOT_APPLICABLE_OPCODES) {
            table.put(op, new OpcodeClassification(
                    op, mnemonicOf(op), Category.NOT_APPLICABLE, SupportLevel.UNSUPPORTED, true, null));
        }
        return Collections.unmodifiableMap(table);
    }

    /**
     * Returns the static classification for {@code opcode} in {@code PcodeVisitor}.
     * Unknown opcodes fail closed as {@link Category#UNKNOWN} with {@link DiagnosticCode#UNSUPPORTED_PCODE_OP}.
     */
    public static OpcodeClassification classifyVisitorOp(int opcode) {
        OpcodeClassification known = VISITOR_TABLE.get(opcode);
        if (known != null) {
            return known;
        }
        return new OpcodeClassification(
                opcode,
                mnemonicOf(opcode),
                Category.UNKNOWN,
                SupportLevel.UNSUPPORTED,
                false,
                DiagnosticCode.UNSUPPORTED_PCODE_OP);
    }

    /**
     * Returns the static classification for {@code opcode} in {@code ConstraintSolver}.
     * Unknown opcodes fail closed as {@link Category#UNKNOWN} with {@link DiagnosticCode#SOLVER_NON_DECISIVE}.
     */
    public static OpcodeClassification classifySolverOp(int opcode) {
        OpcodeClassification known = SOLVER_TABLE.get(opcode);
        if (known != null) {
            return known;
        }
        return new OpcodeClassification(
                opcode,
                mnemonicOf(opcode),
                Category.UNKNOWN,
                SupportLevel.UNSUPPORTED,
                false,
                DiagnosticCode.SOLVER_NON_DECISIVE);
    }

    /**
     * Context-aware {@code ConstraintSolver} classification accounting for singleton vs. non-singleton memory ops
     * and trailing-block {@code CBRANCH} query conditions.
     */
    public static OpcodeClassification classifySolverOp(
            int opcode,
            boolean isSingletonMemoryTarget,
            boolean isTrailingBlockCbranch) {
        if (opcode == PcodeOp.LOAD) {
            return new OpcodeClassification(
                    opcode,
                    mnemonicOf(opcode),
                    Category.EXACT_SUPPORTED,
                    isSingletonMemoryTarget ? SupportLevel.SUPPORTED : SupportLevel.CONSERVATIVE_APPROXIMATED,
                    true,
                    null);
        }
        if (opcode == PcodeOp.STORE && !isSingletonMemoryTarget) {
            return new OpcodeClassification(
                    opcode,
                    mnemonicOf(opcode),
                    Category.UNSUPPORTED,
                    SupportLevel.UNSUPPORTED,
                    false,
                    DiagnosticCode.SOLVER_NON_DECISIVE);
        }
        if (opcode == PcodeOp.CBRANCH && isTrailingBlockCbranch) {
            return new OpcodeClassification(
                    opcode,
                    mnemonicOf(opcode),
                    Category.EXACT_SUPPORTED,
                    SupportLevel.SUPPORTED,
                    true,
                    null);
        }
        return classifySolverOp(opcode);
    }

    /**
     * Returns the unmodifiable deterministic {@code PcodeVisitor} static classification table.
     */
    public static Map<Integer, OpcodeClassification> visitorTable() {
        return VISITOR_TABLE;
    }

    /**
     * Returns the unmodifiable deterministic {@code ConstraintSolver} static classification table.
     */
    public static Map<Integer, OpcodeClassification> solverTable() {
        return SOLVER_TABLE;
    }

    /**
     * Returns the canonical mnemonic for {@code opcode}, falling back to {@code "UNKNOWN(<opcode>)"} for invalid IDs.
     */
    public static String mnemonicOf(int opcode) {
        if (opcode < 0 || opcode >= PcodeOp.PCODE_MAX) {
            return "UNKNOWN(" + opcode + ")";
        }
        String mnemonic = PcodeOp.getMnemonic(opcode);
        return "INVALID_OP".equals(mnemonic) ? "UNKNOWN(" + opcode + ")" : mnemonic;
    }
}
