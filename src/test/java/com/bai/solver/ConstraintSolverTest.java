package com.bai.solver;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.ClobberState;
import com.bai.env.Context;
import com.bai.env.Interval;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.SolverResult.SolverOutcome;
import com.bai.util.ARMProgramTestBase;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.microsoft.z3.BitVecExpr;
import com.microsoft.z3.BitVecSort;
import com.microsoft.z3.BoolExpr;
import com.microsoft.z3.Expr;
import com.microsoft.z3.Optimize;
import com.microsoft.z3.Optimize.Handle;
import com.microsoft.z3.Params;
import com.microsoft.z3.Status;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionStub;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

@SuppressWarnings("unchecked")
public class ConstraintSolverTest extends ARMProgramTestBase {

    private com.microsoft.z3.Context z3Context;
    private Optimize optimize;
    private boolean hasInit = false;

    public void initZ3() {
        if (!hasInit) {
            Map<String, String> config = Map.of("model", "true");
            z3Context = new com.microsoft.z3.Context(config);
            optimize = z3Context.mkOptimize();
            Params params = z3Context.mkParams();
            params.add("timeout", 1000);
            optimize.setParameters(params);
            hasInit = true;
        }
    }

    @Test
    public void testZ3() {
        initZ3();
        Expr r3 = z3Context.mkIntConst("r3");
        Expr r2 = z3Context.mkIntConst("r2");
        BoolExpr boolExpr = z3Context.mkEq(r2, z3Context.mkAdd(r3, r3));
        optimize.Add(boolExpr);

        Expr con = z3Context.mkBoolConst("con");
        boolExpr = z3Context.mkIff(z3Context.mkLe(r3, z3Context.mkInt(11)),
                z3Context.mkEq(con, z3Context.mkTrue()));
        optimize.Add(boolExpr);
        BoolExpr[] constrains = optimize.getAssertions();
        for (BoolExpr constrain : constrains) {
            Logging.warn(constrain.toString());
        }

        Optimize maxOptimize = z3Context.mkOptimize();
        maxOptimize.Add(constrains);
        Optimize minOptimize = z3Context.mkOptimize();
        minOptimize.Add(constrains);
        Optimize.Handle maxHandle = maxOptimize.MkMaximize(r3);
        Optimize.Handle minHandle = minOptimize.MkMinimize(r3);
        Logging.warn("" + maxOptimize.Check(z3Context.mkEq(con, z3Context.mkTrue())).toString());
        Logging.warn("" + maxHandle.getLower() + " " + maxHandle.getUpper());
        Logging.warn("" + minOptimize.Check(z3Context.mkEq(con, z3Context.mkTrue())).toString());
        Logging.warn("" + minHandle.getLower() + " " + minHandle.getUpper());

        maxOptimize = z3Context.mkOptimize();
        maxOptimize.Add(constrains);
        minOptimize = z3Context.mkOptimize();
        minOptimize.Add(constrains);
        maxHandle = maxOptimize.MkMaximize(r2);
        minHandle = minOptimize.MkMinimize(r2);
        Logging.warn("" + maxOptimize.Check(z3Context.mkEq(con, z3Context.mkTrue())).toString());
        Logging.warn("" + maxHandle.getLower() + " " + maxHandle.getUpper());
        Logging.warn("" + minOptimize.Check(z3Context.mkEq(con, z3Context.mkTrue())).toString());
        Logging.warn("" + minHandle.getLower() + " " + minHandle.getUpper());

        Expr test = z3Context.mkIff(
                z3Context.mkEq(
                        z3Context.mkBV(0, 8), z3Context.mkBV(0, 8)),
                z3Context.mkEq(z3Context.mkBoolConst("a"), z3Context.mkTrue())
        );
        Logging.warn(test.toString());
        Logging.warn(test.simplify().toString());

        Expr test1 = z3Context.mkEq(z3Context.mkBoolConst("a"), z3Context.mkTrue());
        Logging.warn(test1.toString());
        Logging.warn(test1.simplify().toString());
    }

    @Test
    public void testVisitCOPY() {
        // (register, 0x8, 4) COPY (const, 0x2000, 4)
        Address instructionAddress = Utils.getDefaultAddress(0x1000);

        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);
        Varnode[] in = {new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize())};
        Varnode out = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);
        ConstraintSolver constraintSolver = new ConstraintSolver();

        AbsEnv tmpEnv = new AbsEnv();
        constraintSolver.visit_COPY(pcode, tmpEnv);
        BoolExpr constrain = constraintSolver.getConstraints()[0];
        Assert.assertEquals(constrain.toString(), "(= bv_0 #x00002000)");

        tmpEnv = new AbsEnv();
        // (register, 0x0, 4) COPY (register, 0x8, 4)
        constraintSolver = new ConstraintSolver();
        in[0] = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);
        constraintSolver.visit_COPY(pcode, tmpEnv);

        // (register, 0x8, 4) COPY (register, 0x0, 4)
        in[0] = new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);
        constraintSolver.visit_COPY(pcode, tmpEnv);

        constrain = constraintSolver.getConstraints()[0];
        Assert.assertEquals(constrain.toString(), "(= bv_1 bv_0)");
        constrain = constraintSolver.getConstraints()[1];
        Assert.assertEquals(constrain.toString(), "(= bv_2 bv_1)");
    }

    @Test
    public void testVisitAdd() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_ADD, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_ADD(pcode, tmpEnv);

        BoolExpr constrain = constraintSolver.getConstraints()[0];
        Assert.assertEquals(constrain.toString(), "(= bv_2 (bvadd bv_0 bv_1))");

        in[0] = out;
        in[1] = new Varnode(Utils.getConstantAddress(123), GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.INT_ADD, in, out);
        constraintSolver.visit_INT_ADD(pcode, tmpEnv);
        constrain = constraintSolver.getConstraints()[1];
        Assert.assertEquals(constrain.toString(), "(= bv_3 (bvadd #x0000007b bv_2))");
    }

    @Test
    public void testVisitINT_EQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_EQUAL, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_EQUAL(pcode, tmpEnv);
        BoolExpr constrain = constraintSolver.getConstraints()[0];
        Assert.assertEquals(constrain.toString(), "(= (= bv_0 bv_1) bool_2)");
    }

    @Test
    public void testVisitINT_NOTEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_NOTEQUAL, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_NOTEQUAL(pcode, tmpEnv);
        BoolExpr constrain = constraintSolver.getConstraints()[0];
        Assert.assertTrue("(not (= (= bv_0 bv_1) bool_2))".equals(constrain.toString())
                || "(= (not (= bv_0 bv_1)) bool_2)".equals(constrain.toString()));
    }

    @Test
    public void testVisitINT_LESS() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(-1L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LESS, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_LESS(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Handle<BitVecSort> maxHandle = optimize.MkMaximize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );

        long max = Long.parseLong(maxHandle.getValue().toString());
        Assert.assertEquals(max, 0xFFFFFFFEL);
        optimize.Pop();

        optimize.Push();
        Handle<BitVecSort> minHandle = optimize.MkMinimize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        long min = Long.parseLong(minHandle.getValue().toString());
        Assert.assertEquals(min, 0);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_SLESS() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(-1L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SLESS, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SLESS(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Handle<BitVecSort> maxHandle = optimize.MkMaximize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );

        long max = Long.parseLong(maxHandle.getValue().toString());
        Assert.assertEquals(max, 0xFFFFFFFEL);
        optimize.Pop();

        optimize.Push();
        Handle<BitVecSort> minHandle = optimize.MkMinimize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        long min = Long.parseLong(minHandle.getValue().toString());
        Assert.assertEquals(min, 0x80000000L);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_LESSEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(-1L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LESSEQUAL, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_LESSEQUAL(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Handle<BitVecSort> maxHandle = optimize.MkMaximize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );

        long max = Long.parseLong(maxHandle.getValue().toString());
        Assert.assertEquals(max, 0xFFFFFFFFL);
        optimize.Pop();

        optimize.Push();
        Handle<BitVecSort> minHandle = optimize.MkMinimize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        long min = Long.parseLong(minHandle.getValue().toString());
        Assert.assertEquals(min, 0);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_SLESSEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(-1L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SLESSEQUAL, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SLESSEQUAL(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Handle<BitVecSort> maxHandle = optimize.MkMaximize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );

        long max = Long.parseLong(maxHandle.getValue().toString());
        Assert.assertEquals(max, 0xFFFFFFFFL);
        optimize.Pop();

        optimize.Push();
        Handle<BitVecSort> minHandle = optimize.MkMinimize(
                constraintSolver.getALocExprHashMap().get(ALoc.getALoc(in[0])));
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        long min = Long.parseLong(minHandle.getValue().toString());
        Assert.assertEquals(min, 0x80000000L);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_ZEXT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);
        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();

        Varnode[] in1 = {new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize())};
        Varnode out1 = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.COPY, in1, out1);
        constraintSolver.visit_COPY(pcode, tmpEnv);

        Varnode[] in2 = {
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize()),
        };

        Varnode out2 = new Varnode(Utils.getUniqueAddress(0x10), 8);
        pcode = new PcodeOp(seq, PcodeOp.INT_ZEXT, in2, out2);

        constraintSolver.visit_INT_ZEXT(pcode, tmpEnv);
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(), Status.SATISFIABLE
        );
        Expr res = optimize.getModel()
                .eval(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out2)), false);
        BitVecExpr bitVecExpr = (BitVecExpr) res;
        Assert.assertEquals(bitVecExpr.getSortSize(), 64);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_SEXT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);
        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();

        Varnode[] in1 = {new Varnode(Utils.getConstantAddress(0xFFFFFFFFL), GlobalState.arch.getDefaultPointerSize())};
        Varnode out1 = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.COPY, in1, out1);
        constraintSolver.visit_COPY(pcode, tmpEnv);

        Varnode[] in2 = {
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize()),
        };

        Varnode out2 = new Varnode(Utils.getUniqueAddress(0x10), 8);
        pcode = new PcodeOp(seq, PcodeOp.INT_ZEXT, in2, out2);

        constraintSolver.visit_INT_SEXT(pcode, tmpEnv);
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(), Status.SATISFIABLE
        );
        Expr res = optimize.getModel()
                .eval(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out2)), false);
        BitVecExpr bitVecExpr = (BitVecExpr) res;
        BigInteger expect = new BigInteger("FFFFFFFFFFFFFFFF", 16);
        BigInteger actual = new BigInteger(bitVecExpr.toString());
        Assert.assertEquals(expect, actual);
        Assert.assertEquals(bitVecExpr.getSortSize(), 64);
        optimize.Pop();
    }

    @Test
    public void testVisitINT_CARRY() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0xFFFFFFFFL), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(2L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_CARRY, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_CARRY(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        optimize.Pop();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkFalse())
                ), Status.UNSATISFIABLE
        );
        optimize.Pop();

        in[0] = new Varnode(Utils.getConstantAddress(1L), GlobalState.arch.getDefaultPointerSize());
        in[1] = new Varnode(Utils.getConstantAddress(1L), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.INT_CARRY, in, out);

        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_CARRY(pcode, tmpEnv);
        z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();
        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.UNSATISFIABLE
        );
        optimize.Pop();

    }

    @Test
    public void testVisitINT_SCARRY() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x7FFFFFFFL), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(2L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_CARRY, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SCARRY(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        optimize.Pop();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkFalse())
                ), Status.UNSATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_SBORROW() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x7FFFFFFFL), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(0x80000000L), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SBORROW(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.SATISFIABLE
        );
        optimize.Pop();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkFalse())
                ), Status.UNSATISFIABLE
        );
        optimize.Pop();

        tmpEnv = new AbsEnv();
        in[0] = new Varnode(Utils.getConstantAddress(-1L), 8);
        in[1] = new Varnode(Utils.getConstantAddress(2), 8);
        out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SBORROW(pcode, tmpEnv);
        optimize = constraintSolver.getOptimize();
        optimize.Push();
        z3Context = constraintSolver.getZ3Context();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkFalse())
                ), Status.SATISFIABLE
        );
        optimize.Pop();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)), z3Context.mkTrue())
                ), Status.UNSATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_2COMP() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0xFFFFFFFFL), GlobalState.arch.getDefaultPointerSize()),
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_2COMP, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_2COMP(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(1, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_NEGATE() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x55555555L), GlobalState.arch.getDefaultPointerSize()),
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_2COMP, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_NEGATE(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0xAAAAAAAAL, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_XOR() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x55555555L), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(0xAAAAAAAAL), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 4);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_XOR(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0xFFFFFFFFL, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_LEFT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(1), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(32), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 4);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_LEFT(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_RIGHT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0xFFFFFFFF), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(16), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 4);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_RIGHT(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0xFFFF, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitINT_SRIGHT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x80000000), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(32), GlobalState.arch.getDefaultPointerSize())
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 4);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_INT_SRIGHT(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0xFFFFFFFF, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitPiece() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x1122), 2),
                new Varnode(Utils.getConstantAddress(0x3344), 2)
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 4);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SBORROW, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_PIECE(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();

        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0x11223344, 32))
                ), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitSubPiece() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0x11223344), 4),
                new Varnode(Utils.getConstantAddress(2), 4)
        };

        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 2);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.SUBPIECE, in, out);

        AbsEnv tmpEnv = new AbsEnv();
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_SUBPIECE(pcode, tmpEnv);
        com.microsoft.z3.Context z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0x1122, 16))
                ), Status.SATISFIABLE
        );
        optimize.Pop();

        tmpEnv = new AbsEnv();
        in[1] = new Varnode(Utils.getConstantAddress(0), 4);
        out = new Varnode(Utils.getUniqueAddress(0x10), 1);
        pcode = new PcodeOp(seq, PcodeOp.SUBPIECE, in, out);
        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_SUBPIECE(pcode, tmpEnv);
        z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();

        optimize.Push();
        Assert.assertEquals(
                optimize.Check(
                        z3Context.mkEq(constraintSolver.getALocExprHashMap().get(ALoc.getALoc(out)),
                                z3Context.mkBV(0x44, 8))
                ), Status.SATISFIABLE
        );
        optimize.Pop();

    }


    @Test
    public void testVisitStoreLoad() {
        AbsEnv tmpEnv = new AbsEnv();

        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()), // addressSpaceId
                Utils.getRegVarnode("r0"),
                Utils.getRegVarnode("r1"),
        };
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(Utils.getDefaultAddress(0x1000), mockContext, true);

        KSet ptrKSet = new KSet(32)
                .insert(new AbsVal(heap, 0x30));
        tmpEnv.set(ALoc.getALoc(in[1]), ptrKSet, true);

        PcodeOp pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        // str r1, [r0]
        // ---  STORE (const, 0x0, 4) , (register, 0x20, 4) , (register, 0x24, 4)
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_STORE(pcode, tmpEnv);

        Varnode[] in1 = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()),
                Utils.getRegVarnode("r0")
        };
        Varnode out = Utils.getRegVarnode("r2");
        PcodeOp pcode1 = new PcodeOp(seq, PcodeOp.LOAD, in1, out);
        // ldr r2, [r0]
        // (register, 0x28, 4) LOAD (const, 0x0, 4) , (register, 0x20, 4)
        constraintSolver.visit_LOAD(pcode1, tmpEnv);
        Expr actual;
        actual = constraintSolver.getALocExprHashMap().get(ALoc.getALoc(heap, 0x30, 4));
        Assert.assertEquals(actual.toString(), "bv_1");
        actual = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Assert.assertEquals(actual.toString(), "bv_0");
        actual = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r2"));
        Assert.assertEquals(actual.toString(), "bv_2");

        optimize = constraintSolver.getOptimize();
        optimize.Push();
        Expr e1 = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Expr e2 = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r2"));
        Assert.assertEquals(
                optimize.Check(constraintSolver.getZ3Context().mkEq(e1, e2)), Status.SATISFIABLE
        );
        optimize.Pop();
    }

    @Test
    public void testVisitStoreLoadConst() {
        AbsEnv tmpEnv = new AbsEnv();

        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()), // addressSpaceId
                Utils.getRegVarnode("r0"),
                new Varnode(Utils.getConstantAddress(0x11223344), GlobalState.arch.getDefaultPointerSize())
        };
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(Utils.getDefaultAddress(0x1000), mockContext, true);

        KSet ptrKSet = new KSet(32)
                .insert(new AbsVal(heap, 0x30));
        tmpEnv.set(ALoc.getALoc(in[1]), ptrKSet, true);

        PcodeOp pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        // str 0x11223344, [r0]
        // ---  STORE (const, 0x0, 4) , (register, 0x20, 4) , (register, 0x24, 4)
        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_STORE(pcode, tmpEnv);

        Varnode[] in1 = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()),
                Utils.getRegVarnode("r0")
        };
        Varnode out = Utils.getRegVarnode("r2");
        PcodeOp pcode1 = new PcodeOp(seq, PcodeOp.LOAD, in1, out);
        // ldr r2, [r0]
        // (register, 0x28, 4) LOAD (const, 0x0, 4) , (register, 0x20, 4)
        constraintSolver.visit_LOAD(pcode1, tmpEnv);
        z3Context = constraintSolver.getZ3Context();
        optimize = constraintSolver.getOptimize();
        Expr expr;
        expr = constraintSolver.getALocExprHashMap().get(ALoc.getALoc(heap, 0x30, 4));
        Assert.assertEquals(
                optimize.Check(z3Context.mkEq(expr, z3Context.mkBV(0x11223344L, 32))), Status.SATISFIABLE
        );


        expr = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r2"));
        Assert.assertEquals(
                optimize.Check(z3Context.mkEq(expr, z3Context.mkBV(0x11223344L, 32))), Status.SATISFIABLE
        );

    }

    @Test
    public void testVisitLoad() {
        AbsEnv tmpEnv = new AbsEnv();
        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()),
                Utils.getRegVarnode("r0")
        };
        Varnode out = Utils.getRegVarnode("r1");
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.LOAD, in, out);
        // ldr r1, [r0]
        // (register, 0x24, 4) LOAD (const, 0x0, 4) , (register, 0x20, 4)

        // r0->top
        tmpEnv.set(Reg.getALoc("r0"), KSet.getTop(), true);

        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_LOAD(pcode, tmpEnv);
        Assert.assertTrue(tmpEnv.get(Reg.getALoc("r1")).isTop());
        Expr constraint = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Assert.assertEquals(constraint.toString(), "bv_0");

        // r0->absent (Reg absent -> TOP under strict §6.2 AbsEnv.get)
        tmpEnv = new AbsEnv();
        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_LOAD(pcode, tmpEnv);
        Assert.assertTrue(tmpEnv.get(Reg.getALoc("r1")).isTop());
        constraint = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Assert.assertEquals(constraint.toString(), "bv_0");

        // ldr r1, [0x2000]
        int txId = program.startTransaction("init memory");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(Utils.getDefaultAddress(0x2000), Utils.fromHexString("44332211"));
        } catch (MemoryAccessException e) {
            System.out.println(e);
        }
        program.endTransaction(txId, true);

        in[1] = new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.LOAD, in, out);
        // (register, 0x24, 4) LOAD (const, 0x0, 4) , (const, 0x2000, 4)
        tmpEnv = new AbsEnv();
        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_LOAD(pcode, tmpEnv);
        KSet r1Kset = tmpEnv.get(Reg.getALoc("r1"));
        Assert.assertTrue(r1Kset.isSingleton());
        AbsVal absVal = r1Kset.getInnerSet().iterator().next();
        Assert.assertEquals(0x11223344L, absVal.getValue());

        optimize = constraintSolver.getOptimize();
        z3Context = constraintSolver.getZ3Context();
        Logging.debug(constraintSolver.getOptimize().toString());

        Expr expr = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Assert.assertEquals(
                optimize.Check(z3Context.mkEq(expr, z3Context.mkBV(0x11223344L, 32))), Status.SATISFIABLE
        );

    }

    @Test
    public void testVisitStore() {

        AbsEnv tmpEnv = new AbsEnv();
        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        // str r1, [r0]
        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()), // addressSpaceId
                Utils.getRegVarnode("r0"),
                Utils.getRegVarnode("r1")
        };
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);

        // r0-> TOP
        tmpEnv.set(Reg.getALoc("r0"), KSet.getTop(), true);
        KSet r1KSet = new KSet(32).insert(new AbsVal(0x11223344L));
        tmpEnv.set(Reg.getALoc("r1"), r1KSet, true);

        ConstraintSolver constraintSolver = new ConstraintSolver();
        constraintSolver.visit_STORE(pcode, tmpEnv);
        KSet r0KSet = tmpEnv.get(Reg.getALoc("r0"));
        Assert.assertTrue(r0KSet.isTop());
        // generate no constraint.
        Assert.assertEquals(0, constraintSolver.getConstraints().length);

        // r0 -> BOT
        tmpEnv = new AbsEnv();
        constraintSolver = new ConstraintSolver();
        constraintSolver.visit_STORE(pcode, tmpEnv);
        // generate no constraint.
        Assert.assertEquals(0, constraintSolver.getConstraints().length);

        // str r1, [0x3000]
        // r1->[(Global, 0x11223344)]
        int txId = program.startTransaction("init memory");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x3000", 0x1000);
        mem.setWrite(true);
        program.endTransaction(txId, true);

        in[1] = new Varnode(Utils.getConstantAddress(0x3000), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        constraintSolver = new ConstraintSolver();
        r1KSet = new KSet(32).insert(new AbsVal(0x11223344L));
        tmpEnv.set(Reg.getALoc("r1"), r1KSet, true);
        constraintSolver.visit_STORE(pcode, tmpEnv);

        optimize = constraintSolver.getOptimize();
        z3Context = constraintSolver.getZ3Context();
        KSet actual = tmpEnv.get(ALoc.getALoc(Global.getInstance(), 0x3000, GlobalState.arch.getDefaultPointerSize()));
        Assert.assertEquals(actual, r1KSet);

        Expr expr1 = constraintSolver.getALocExprHashMap().get(Reg.getALoc("r1"));
        Expr expr2 = constraintSolver.getALocExprHashMap().get(ALoc.getALoc(Global.getInstance(), 0x3000, 4));
        Assert.assertEquals(
                optimize.Check(z3Context.mkEq(expr1, expr2)), Status.SATISFIABLE
        );

    }

    @Test
    public void testUnsatDefaultLowerBounds() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address cbranchAddr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(cbranchAddr, 0);
        Varnode[] in = {
                new Varnode(Utils.getDefaultAddress(0x1010), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(0), 1)
        };
        PcodeOp cbranchOp = new PcodeOp(seq, PcodeOp.CBRANCH, in, null);

        InstructionStub cbranchInst = new InstructionStub() {
            @Override
            public PcodeOp[] getPcode() {
                return new PcodeOp[]{cbranchOp};
            }

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                return getPcode();
            }
        };

        FlatProgramAPI mockFlatApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockFlatApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockFlatApi.getInstructionAt(cbranchAddr)).thenReturn(cbranchInst);
        GlobalState.flatAPI = mockFlatApi;
        try (ConstraintSolver constraintSolver = new ConstraintSolver()) {
            com.microsoft.z3.Context solverZ3Ctx = constraintSolver.getZ3Context();

            ALoc reg32 = ALoc.getALoc(Utils.getRegVarnode("r0"));
            ALoc reg128 = ALoc.getALoc(Reg.getInstance(), 0x200, 16);
            BitVecExpr bv32 = solverZ3Ctx.mkBVConst("bv_32", 32);
            BitVecExpr bv128 = solverZ3Ctx.mkBVConst("bv_128", 128);
            constraintSolver.getALocExprHashMap().put(reg32, bv32);
            constraintSolver.getALocExprHashMap().put(reg128, bv128);

            SolverResult unsatResult = constraintSolver.solveWithResult(cbranchAddr, true);
            Assert.assertEquals(SolverOutcome.UNSAT, unsatResult.getOutcome());
            Assert.assertTrue(unsatResult.getBounds().isEmpty());

            Map<ALoc, Interval> bounds = constraintSolver.solveBounds(cbranchAddr, true);
            Assert.assertTrue(bounds.isEmpty());

            // When the branch condition is SAT (false == false), 32-bit and 128-bit ALocs
            // solve via IntNum.getBigInteger() without 64-bit overflow.
            BigInteger largeVal = BigInteger.ONE.shiftLeft(100);
            constraintSolver.getOptimize().Add(
                    solverZ3Ctx.mkEq(bv128, solverZ3Ctx.mkBV(largeVal.toString(), 128)));

            SolverResult satResult = constraintSolver.solveWithResult(cbranchAddr, false);
            Assert.assertEquals(SolverOutcome.SAT_PRUNED, satResult.getOutcome());
            Map<ALoc, Interval> satBounds = satResult.getBounds();

            Interval interval32 = satBounds.get(reg32);
            Assert.assertNotNull(interval32);
            Assert.assertFalse(interval32.isBig());
            Assert.assertEquals(-(1L << 31), interval32.getLower());
            Assert.assertEquals((1L << 31) - 1, interval32.getUpper());
            Assert.assertTrue(interval32.getLower() <= interval32.getUpper());

            Interval interval128 = satBounds.get(reg128);
            Assert.assertNotNull(interval128);
            Assert.assertTrue(interval128.isBig());
            Assert.assertEquals(largeVal, interval128.getLowerBig());
            Assert.assertEquals(largeVal, interval128.getUpperBig());
            Assert.assertTrue(interval128.getLowerBig().compareTo(interval128.getUpperBig()) <= 0);
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testInitializeStopsWhenNoInstructionAfterMaxAddress() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address addr1 = Utils.getDefaultAddress(0x1000);
        Address addr2 = Utils.getDefaultAddress(0x1004);

        SequenceNumber seq = new SequenceNumber(addr2, 0);
        Varnode[] in = {new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize())};
        Varnode out = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp copyOp = new PcodeOp(seq, PcodeOp.COPY, in, out);

        InstructionStub inst1 = new InstructionStub() {
            @Override
            public Address getAddress() {
                return addr1;
            }

            @Override
            public PcodeOp[] getPcode() {
                return new PcodeOp[0];
            }

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                return getPcode();
            }
        };

        InstructionStub inst2 = new InstructionStub() {
            @Override
            public Address getAddress() {
                return addr2;
            }

            @Override
            public PcodeOp[] getPcode() {
                return new PcodeOp[]{copyOp};
            }

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                return getPcode();
            }
        };

        FlatProgramAPI mockFlatApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockFlatApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockFlatApi.getInstructionAt(addr1)).thenReturn(inst1);
        Mockito.when(mockFlatApi.getInstructionAt(addr2)).thenReturn(inst2);
        Mockito.when(mockFlatApi.getInstructionAfter(addr1)).thenReturn(inst2);
        Mockito.when(mockFlatApi.getInstructionAfter(addr2)).thenReturn(null);
        GlobalState.flatAPI = mockFlatApi;

        Context mockContext = Mockito.mock(Context.class);
        Mockito.when(mockContext.getValueBefore(Mockito.any(Address.class))).thenReturn(new AbsEnv());

        try (ConstraintSolver constraintSolver = new ConstraintSolver()) {
            AddressRange range = new AddressRangeImpl(addr1, addr2);
            constraintSolver.initialize(range, mockContext);
            Assert.assertEquals(1, constraintSolver.getConstraints().length);
            Assert.assertEquals("(= bv_0 #x00002000)", constraintSolver.getConstraints()[0].toString());
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    private static ALoc regALoc(String name) {
        return ALoc.getALoc(Utils.getRegVarnode(name));
    }

    private static RunSession buildRunSession(boolean enableZ3, long queryMs, long totalMs) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig config = new AnalysisConfig(
                1,
                manifest.profileId(),
                new AnalysisConfig.EntryPoint("ram", "0x1000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                new AnalysisSettings(50, 3, 1024, 10000, enableZ3),
                new LimitsSettings(
                        65536L,
                        60000L,
                        queryMs,
                        totalMs,
                        1000,
                        1024L * 1024 * 1024,
                        16,
                        1024L * 1024 * 1024,
                        1024L * 1024,
                        1000L));
        return RunSession.create(manifest, config, true, TaskMonitor.DUMMY);
    }

    private static Instruction mockInst(Address addr, PcodeOp... ops) {
        return new InstructionStub() {
            @Override
            public Address getAddress() {
                return addr;
            }

            @Override
            public PcodeOp[] getPcode() {
                throw new AssertionError("Raw getPcode() must not be called; use getPcode(true)");
            }

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                Assert.assertTrue(includeOverrides);
                return ops;
            }
        };
    }

    @Test
    public void testAllSevenSolverOutcomesAndDisabled() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address addrCmp = Utils.getDefaultAddress(0x1000);
        Address addrBr = Utils.getDefaultAddress(0x1004);
        Address targetAddr = Utils.getDefaultAddress(0x1020);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode ten = new Varnode(Utils.getConstantAddress(10), 4);
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp slessOp = new PcodeOp(new SequenceNumber(addrCmp, 0), PcodeOp.INT_SLESS, new Varnode[]{r0, ten}, zf);
        PcodeOp cbranchOp = new PcodeOp(new SequenceNumber(addrBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(targetAddr, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(addrCmp);
        Context ctx = Mockito.mock(Context.class);
        Mockito.when(ctx.getFunction()).thenReturn(fn);
        Mockito.when(ctx.getCallString()).thenReturn(new long[0]);
        Mockito.when(ctx.getValueBefore(Mockito.any(Address.class))).thenReturn(new AbsEnv());

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(addrCmp)).thenReturn(mockInst(addrCmp, slessOp));
        Mockito.when(mockApi.getInstructionAt(addrBr)).thenReturn(mockInst(addrBr, cbranchOp));
        Mockito.when(mockApi.getInstructionAfter(addrCmp)).thenReturn(mockInst(addrBr, cbranchOp));
        Mockito.when(mockApi.getInstructionAfter(addrBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            // 1. DISABLED
            RunSession disabledSession = buildRunSession(false, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);
            try (ConstraintSolver solver = new ConstraintSolver(disabledSession, view)) {
                solver.initialize(new AddressRangeImpl(addrCmp, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, true);
                Assert.assertTrue(res.isDisabled());
                Assert.assertFalse(res.isDecisive());
                Assert.assertTrue(res.getBounds().isEmpty());
            }

            // 2. SAT_PRUNED
            RunSession session = buildRunSession(true, 1000L, 10000L);
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(addrCmp, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, true);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, res.getOutcome());
                Assert.assertTrue(res.isDecisive());
                Assert.assertFalse(res.isFromCache());
                Assert.assertEquals(Interval.of(Integer.MIN_VALUE, 9L), res.getBounds().get(regALoc("r0")));
            }

            // 3. SAT_NO_REFINEMENT (constant true condition with empty targetEnv)
            PcodeOp constTrueBr = new PcodeOp(new SequenceNumber(addrBr, 0), PcodeOp.CBRANCH,
                    new Varnode[]{new Varnode(targetAddr, 4), new Varnode(Utils.getConstantAddress(1), 1)}, null);
            FrozenPcodeView constTrueView = new FrozenPcodeView(
                    a -> a.equals(addrBr) ? mockInst(addrBr, constTrueBr) : null);
            RunSession constTrueSession = buildRunSession(true, 1000L, 10000L);
            try (ConstraintSolver solver = new ConstraintSolver(constTrueSession, constTrueView)) {
                solver.initialize(new AddressRangeImpl(addrBr, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, true);
                Assert.assertEquals(SolverOutcome.SAT_NO_REFINEMENT, res.getOutcome());
                Assert.assertTrue(res.getBounds().isEmpty());
            }

            // 4. UNSAT (constant true condition queried with condition=false)
            try (ConstraintSolver solver = new ConstraintSolver(constTrueSession, constTrueView)) {
                solver.initialize(new AddressRangeImpl(addrBr, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, false);
                Assert.assertEquals(SolverOutcome.UNSAT, res.getOutcome());
                Assert.assertTrue(res.getBounds().isEmpty());
            }

            // 5. UNSUPPORTED (POPCOUNT / CALL / LZCOUNT / FLOAT_ADD / CALLOTHER etc.)
            RunSession unsupSession = buildRunSession(true, 1000L, 10000L);
            PcodeOp popcnt = new PcodeOp(new SequenceNumber(addrCmp, 0), PcodeOp.POPCOUNT, new Varnode[]{r0}, zf);
            FrozenPcodeView unsupView = new FrozenPcodeView(a -> {
                if (a.equals(addrCmp)) {
                    return mockInst(addrCmp, popcnt);
                }
                if (a.equals(addrBr)) {
                    return mockInst(addrBr, cbranchOp);
                }
                return null;
            });
            try (ConstraintSolver solver = new ConstraintSolver(unsupSession, unsupView)) {
                solver.initialize(new AddressRangeImpl(addrCmp, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, true);
                Assert.assertEquals(SolverOutcome.UNSUPPORTED, res.getOutcome());
                Assert.assertFalse(res.getDiagnosticTemplates().isEmpty());
                Assert.assertEquals(DiagnosticCode.SOLVER_NON_DECISIVE, res.getDiagnosticTemplates().get(0).code());
            }

            // 6. TIMEOUT (exhausted cumulative solver_total_ms = 0)
            RunSession zeroBudgetSession = buildRunSession(true, 1000L, 0L);
            try (ConstraintSolver solver = new ConstraintSolver(zeroBudgetSession, view)) {
                solver.initialize(new AddressRangeImpl(addrCmp, addrBr), ctx);
                SolverResult res = solver.solveWithResult(addrBr, true);
                Assert.assertEquals(SolverOutcome.TIMEOUT, res.getOutcome());
                Assert.assertFalse(res.isFromCache());
            }

            // 7. UNKNOWN (direct status classification + non-linear/unsolved status)
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                SolverResult unknownRes = solver.classifyNonSatStatus(Status.UNKNOWN, "incomplete", addrBr);
                Assert.assertEquals(SolverOutcome.UNKNOWN, unknownRes.getOutcome());
                Assert.assertEquals(DiagnosticCode.SOLVER_NON_DECISIVE,
                        unknownRes.getDiagnosticTemplates().get(0).code());
            }

            // 8. ERROR (non-CBRANCH instruction)
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                SolverResult errRes = solver.solveWithResult(addrCmp, true);
                Assert.assertEquals(SolverOutcome.ERROR, errRes.getOutcome());
                Assert.assertEquals(DiagnosticCode.SOLVER_NON_DECISIVE,
                        errRes.getDiagnosticTemplates().get(0).code());
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testBackwardConeOfInfluenceDisjointStoreSkippedVsAliasingStoreUnsupported() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        int txId = program.startTransaction("coi memory");
        try {
            MemoryBlock data = programBuilder.createMemory(".data", "0x3000", 0x2000);
            data.setRead(true);
            data.setWrite(true);
            data.putBytes(Utils.getDefaultAddress(0x3000), Utils.fromHexString("01000000"));
        } catch (MemoryAccessException e) {
            Assert.fail(e.getMessage());
        } finally {
            program.endTransaction(txId, true);
        }

        Address aStore = Utils.getDefaultAddress(0x1000);
        Address aLoad = Utils.getDefaultAddress(0x1004);
        Address aCmp = Utils.getDefaultAddress(0x1008);
        Address aBr = Utils.getDefaultAddress(0x100c);
        Address target = Utils.getDefaultAddress(0x1040);

        Varnode spaceId = new Varnode(Utils.getConstantAddress(0), 4);
        Varnode r1 = Utils.getRegVarnode("r1"); // store ptr
        Varnode r2 = Utils.getRegVarnode("r2"); // store val
        Varnode r3 = Utils.getRegVarnode("r3"); // load ptr
        Varnode r0 = Utils.getRegVarnode("r0"); // loaded val
        // Flag register survives across instruction boundaries (unlike Unique temporaries)
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp storeOp = new PcodeOp(new SequenceNumber(aStore, 0), PcodeOp.STORE, new Varnode[]{spaceId, r1, r2}, null);
        PcodeOp loadOp = new PcodeOp(new SequenceNumber(aLoad, 0), PcodeOp.LOAD, new Varnode[]{spaceId, r3}, r0);
        PcodeOp cmpOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_SLESS,
                new Varnode[]{r0, new Varnode(Utils.getConstantAddress(10), 4)}, zf);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aStore);

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getMemoryBlock(Mockito.any(Address.class)))
                .thenAnswer(inv -> origFlatApi.getMemoryBlock((Address) inv.getArgument(0)));
        Mockito.when(mockApi.toAddr(Mockito.anyLong()))
                .thenAnswer(inv -> origFlatApi.toAddr(((Long) inv.getArgument(0)).longValue()));
        try {
            Mockito.when(mockApi.getBytes(Mockito.any(Address.class), Mockito.anyInt()))
                    .thenAnswer(inv -> origFlatApi.getBytes(
                            (Address) inv.getArgument(0), (Integer) inv.getArgument(1)));
        } catch (MemoryAccessException e) {
            Assert.fail(e.getMessage());
        }
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aStore)).thenReturn(mockInst(aStore, storeOp));
        Mockito.when(mockApi.getInstructionAt(aLoad)).thenReturn(mockInst(aLoad, loadOp));
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, cmpOp));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aStore)).thenReturn(mockInst(aLoad, loadOp));
        Mockito.when(mockApi.getInstructionAfter(aLoad)).thenReturn(mockInst(aCmp, cmpOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            RunSession session = buildRunSession(true, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);

            // Disjoint multi-target array STORE at {0x4000, 0x4004} vs LOAD from {0x3000}: skipped!
            AbsEnv disjointEnv = new AbsEnv();
            disjointEnv.set(regALoc("r1"),
                    new KSet(32).insert(new AbsVal(0x4000L)).insert(new AbsVal(0x4004L)), true);
            disjointEnv.set(regALoc("r3"), new KSet(32).insert(new AbsVal(0x3000L)), true);
            Context ctxDisjoint = Mockito.mock(Context.class);
            Mockito.when(ctxDisjoint.getFunction()).thenReturn(fn);
            Mockito.when(ctxDisjoint.getCallString()).thenReturn(new long[0]);
            Mockito.when(ctxDisjoint.getValueBefore(Mockito.any(Address.class))).thenReturn(disjointEnv);

            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aStore, aBr), ctxDisjoint);
                SolverResult res = solver.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, res.getOutcome());
                Assert.assertTrue(res.getDiagnosticTemplates().isEmpty());
                Assert.assertEquals(Interval.of(Integer.MIN_VALUE, 9L), res.getBounds().get(regALoc("r0")));
            }

            // Aliasing non-singleton STORE at {0x3000, 0x3004} vs LOAD from {0x3000}: UNSUPPORTED!
            AbsEnv aliasingEnv = new AbsEnv();
            aliasingEnv.set(regALoc("r1"),
                    new KSet(32).insert(new AbsVal(0x3000L)).insert(new AbsVal(0x3004L)), true);
            aliasingEnv.set(regALoc("r3"), new KSet(32).insert(new AbsVal(0x3000L)), true);
            Context ctxAlias = Mockito.mock(Context.class);
            Mockito.when(ctxAlias.getFunction()).thenReturn(fn);
            Mockito.when(ctxAlias.getCallString()).thenReturn(new long[]{0x2000L});
            Mockito.when(ctxAlias.getValueBefore(Mockito.any(Address.class))).thenReturn(aliasingEnv);

            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aStore, aBr), ctxAlias);
                SolverResult res = solver.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.UNSUPPORTED, res.getOutcome());
                Assert.assertFalse(res.getDiagnosticTemplates().isEmpty());
                Assert.assertEquals(DiagnosticCode.SOLVER_NON_DECISIVE, res.getDiagnosticTemplates().get(0).code());
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testOverlappingALocInvalidationOnWriteAndStore() {
        Address addr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(addr, 0);
        Varnode r0Full = new Varnode(Utils.getRegisterAddress(0), 4);
        Varnode r0Byte0 = new Varnode(Utils.getRegisterAddress(0), 1);

        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            // Define full 4-byte r0 = 0x11223344
            solver.visit_COPY(new PcodeOp(seq, PcodeOp.COPY,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0x11223344L), 4)}, r0Full), tmpEnv);
            Assert.assertNotNull(solver.getALocExprHashMap().get(ALoc.getALoc(Reg.getInstance(), 0, 4)));

            // Write 1-byte low slice: must invalidate overlapping 4-byte r0!
            solver.visit_COPY(new PcodeOp(seq, PcodeOp.COPY,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0x55L), 1)}, r0Byte0), tmpEnv);
            Assert.assertNull(solver.getALocExprHashMap().get(ALoc.getALoc(Reg.getInstance(), 0, 4)));
            Assert.assertNotNull(solver.getALocExprHashMap().get(ALoc.getALoc(Reg.getInstance(), 0, 1)));

            // Re-write 4-byte r0: must invalidate overlapping 1-byte slice!
            solver.visit_COPY(new PcodeOp(seq, PcodeOp.COPY,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0x99L), 4)}, r0Full), tmpEnv);
            Assert.assertNull(solver.getALocExprHashMap().get(ALoc.getALoc(Reg.getInstance(), 0, 1)));
            Assert.assertNotNull(solver.getALocExprHashMap().get(ALoc.getALoc(Reg.getInstance(), 0, 4)));
        }
    }

    @Test
    public void testNonSingletonLoadUnconstrainedBVEmitsZeroDiagnostics() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address aLoad = Utils.getDefaultAddress(0x1000);
        Address aCmp = Utils.getDefaultAddress(0x1004);
        Address aBr = Utils.getDefaultAddress(0x1008);
        Address target = Utils.getDefaultAddress(0x1020);
        Varnode spaceId = new Varnode(Utils.getConstantAddress(0), 4);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode r1 = Utils.getRegVarnode("r1");
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp loadOp = new PcodeOp(new SequenceNumber(aLoad, 0), PcodeOp.LOAD, new Varnode[]{spaceId, r0}, r1);
        PcodeOp cmpOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_SLESS,
                new Varnode[]{r1, new Varnode(Utils.getConstantAddress(5), 4)}, zf);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aLoad);
        AbsEnv env = new AbsEnv();
        env.set(regALoc("r0"), new KSet(32).insert(new AbsVal(0x3000L)).insert(new AbsVal(0x3004L)), true);
        Context ctx = Mockito.mock(Context.class);
        Mockito.when(ctx.getFunction()).thenReturn(fn);
        Mockito.when(ctx.getCallString()).thenReturn(new long[0]);
        Mockito.when(ctx.getValueBefore(Mockito.any(Address.class))).thenReturn(env);

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aLoad)).thenReturn(mockInst(aLoad, loadOp));
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, cmpOp));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aLoad)).thenReturn(mockInst(aCmp, cmpOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            RunSession session = buildRunSession(true, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aLoad, aBr), ctx);
                SolverResult res = solver.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, res.getOutcome());
                Assert.assertTrue(res.getDiagnosticTemplates().isEmpty());
                Assert.assertEquals(Interval.of(Integer.MIN_VALUE, 4L), res.getBounds().get(regALoc("r1")));
                Assert.assertEquals(ObligationStatus.SATISFIED,
                        session.getObligationTracker().getStatus(NativeObligationId.SOLVER));
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testIntNumGetBigIntegerNoOverflowOn64BitAndTargetPruning() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address aCmp = Utils.getDefaultAddress(0x1000);
        Address aBr = Utils.getDefaultAddress(0x1004);
        Address target = Utils.getDefaultAddress(0x1020);
        Varnode r0x64 = new Varnode(Utils.getRegisterAddress(0), 8);
        Varnode r1x64 = new Varnode(Utils.getRegisterAddress(8), 8);
        Varnode limit = new Varnode(Utils.getConstantAddress(10L), 8);
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp cmpOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_LESS, new Varnode[]{r0x64, limit}, zf);
        PcodeOp copyOp = new PcodeOp(new SequenceNumber(aCmp, 1), PcodeOp.COPY,
                new Varnode[]{new Varnode(Utils.getConstantAddress(42L), 8)}, r1x64);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aCmp);
        Context ctx = Mockito.mock(Context.class);
        Mockito.when(ctx.getFunction()).thenReturn(fn);
        Mockito.when(ctx.getCallString()).thenReturn(new long[0]);
        Mockito.when(ctx.getValueBefore(Mockito.any(Address.class))).thenReturn(new AbsEnv());

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, cmpOp, copyOp));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            RunSession session = buildRunSession(true, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);
            ALoc r0Loc = ALoc.getALoc(Reg.getInstance(), 0, 8);
            ALoc r1Loc = ALoc.getALoc(Reg.getInstance(), 8, 8);

            // Unsigned 64-bit r0 < 10: signed interval contains negative values (from MSB=1) and [0..9],
            // which spans [Long.MIN_VALUE, Long.MAX_VALUE] unless further constrained; test target pruning:
            AbsEnv targetEnv = new AbsEnv();
            targetEnv.set(r0Loc, new KSet(64).insert(new AbsVal(5L)).insert(new AbsVal(20L)), true);
            Local localRegion = Local.getLocal(fn);
            targetEnv.set(r1Loc, new KSet(64).insert(new AbsVal(localRegion, -8L)), true); // non-Global region!

            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aCmp, aBr), ctx);
                // Constrain r0 >= 0 signed so max is 9 via IntNum.getBigInteger() on 64-bit BV
                solver.getOptimize().Add(solver.getZ3Context().mkBVSGE(
                        (BitVecExpr) solver.getALocExprHashMap().get(r0Loc),
                        solver.getZ3Context().mkBV(0L, 64)));
                SolverResult res = solver.solveWithResult(aBr, true, targetEnv);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, res.getOutcome());
                Assert.assertTrue(res.getBounds().containsKey(r0Loc));
                Assert.assertFalse("Non-Global target ALoc must be pruned", res.getBounds().containsKey(r1Loc));
                Assert.assertEquals(Interval.of(0L, 9L), res.getBounds().get(r0Loc));
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testLruCacheDeterministicOnlyAndDiagnosticRestampingAcrossContexts() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address aCmp = Utils.getDefaultAddress(0x1000);
        Address aBr = Utils.getDefaultAddress(0x1004);
        Address target = Utils.getDefaultAddress(0x1020);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp popcnt = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.POPCOUNT, new Varnode[]{r0}, zf);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aCmp);

        AbsEnv env1 = new AbsEnv();
        env1.set(regALoc("r0"), new KSet(32).insert(new AbsVal(1L)), true);

        Context ctx1 = Mockito.mock(Context.class);
        Mockito.when(ctx1.getFunction()).thenReturn(fn);
        Mockito.when(ctx1.getCallString()).thenReturn(new long[]{0x2000L});
        Mockito.when(ctx1.getValueBefore(Mockito.any(Address.class))).thenReturn(env1);

        Context ctx2 = Mockito.mock(Context.class);
        Mockito.when(ctx2.getFunction()).thenReturn(fn);
        Mockito.when(ctx2.getCallString()).thenReturn(new long[]{0x3000L});
        Mockito.when(ctx2.getValueBefore(Mockito.any(Address.class))).thenReturn(env1);

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, popcnt));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            RunSession session = buildRunSession(true, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);

            // Context 1: cache miss -> UNSUPPORTED, emits diagnostic in ctx1 scope
            try (ConstraintSolver solver1 = new ConstraintSolver(session, view)) {
                solver1.initialize(new AddressRangeImpl(aCmp, aBr), ctx1);
                SolverResult res1 = solver1.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.UNSUPPORTED, res1.getOutcome());
                Assert.assertFalse(res1.isFromCache());
            }

            // Context 2 (different ContextId, identical FunctionId + Snapshot): cache hit & re-stamped!
            try (ConstraintSolver solver2 = new ConstraintSolver(session, view)) {
                solver2.initialize(new AddressRangeImpl(aCmp, aBr), ctx2);
                SolverResult res2 = solver2.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.UNSUPPORTED, res2.getOutcome());
                Assert.assertTrue(res2.isFromCache());
            }

            FunctionId fnId = new FunctionId("ram", "0x1000");
            ContextId cid1 = new ContextId(fnId, List.of("0x2000"));
            ContextId cid2 = new ContextId(fnId, List.of("0x3000"));
            Assert.assertEquals(ObligationStatus.UNSATISFIED,
                    session.getObligationTracker().getStatusForScope(
                            ScopeId.context(cid1), NativeObligationId.SOLVER));
            Assert.assertEquals(ObligationStatus.UNSATISFIED,
                    session.getObligationTracker().getStatusForScope(
                            ScopeId.context(cid2), NativeObligationId.SOLVER));
            Assert.assertEquals(2, session.getDiagnosticCollector().size());

            // Changing ClobberState in AbsEnv.Snapshot must miss cache
            AbsEnv envClobbered = new AbsEnv(env1);
            envClobbered.setClobberState(ClobberState.EMPTY.addSpan(
                    Global.getInstance(), 0x5000L, 0x5004L, false, ProvenanceSet.empty()));
            Context ctx3 = Mockito.mock(Context.class);
            Mockito.when(ctx3.getFunction()).thenReturn(fn);
            Mockito.when(ctx3.getCallString()).thenReturn(new long[]{0x4000L});
            Mockito.when(ctx3.getValueBefore(Mockito.any(Address.class))).thenReturn(envClobbered);
            try (ConstraintSolver solver3 = new ConstraintSolver(session, view)) {
                solver3.initialize(new AddressRangeImpl(aCmp, aBr), ctx3);
                SolverResult res3 = solver3.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.UNSUPPORTED, res3.getOutcome());
                Assert.assertFalse(res3.isFromCache());
            }

            // Non-deterministic TIMEOUT must NEVER be cached
            RunSession zeroBudget = buildRunSession(true, 1000L, 0L);
            PcodeOp slessOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_SLESS,
                    new Varnode[]{r0, new Varnode(Utils.getConstantAddress(10), 4)}, zf);
            FrozenPcodeView satView = new FrozenPcodeView(a -> {
                if (a.equals(aCmp)) {
                    return mockInst(aCmp, slessOp);
                }
                if (a.equals(aBr)) {
                    return mockInst(aBr, brOp);
                }
                return null;
            });
            try (ConstraintSolver s4 = new ConstraintSolver(zeroBudget, satView);
                 ConstraintSolver s5 = new ConstraintSolver(zeroBudget, satView)) {
                s4.initialize(new AddressRangeImpl(aCmp, aBr), ctx1);
                SolverResult t1 = s4.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.TIMEOUT, t1.getOutcome());
                Assert.assertFalse(t1.isFromCache());

                s5.initialize(new AddressRangeImpl(aCmp, aBr), ctx1);
                SolverResult t2 = s5.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.TIMEOUT, t2.getOutcome());
                Assert.assertFalse(t2.isFromCache());
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testPerSiteCircuitBreakerTripsAfterRepeatedFailures() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address aCmp = Utils.getDefaultAddress(0x1000);
        Address aBr = Utils.getDefaultAddress(0x1004);
        Address target = Utils.getDefaultAddress(0x1020);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp slessOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_SLESS,
                new Varnode[]{r0, new Varnode(Utils.getConstantAddress(10), 4)}, zf);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aCmp);
        Context ctx = Mockito.mock(Context.class);
        Mockito.when(ctx.getFunction()).thenReturn(fn);
        Mockito.when(ctx.getCallString()).thenReturn(new long[]{0x2000L});
        Mockito.when(ctx.getValueBefore(Mockito.any(Address.class))).thenReturn(new AbsEnv());

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, slessOp));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            RunSession session = buildRunSession(true, 1000L, 10000L);
            FrozenPcodeView view = new FrozenPcodeView(mockApi);
            // Trigger 3 consecutive ERRORs (non-CBRANCH address aCmp) at site (ctx, aCmp),
            // then verify circuit breaker trips on the 4th call at that site!
            for (int i = 0; i < 3; i++) {
                try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                    SolverResult err = solver.solveWithResult(aCmp, true);
                    Assert.assertEquals(SolverOutcome.ERROR, err.getOutcome());
                }
            }
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                SolverResult tripped = solver.solveWithResult(aCmp, true);
                Assert.assertTrue(tripped.getOutcome() == SolverOutcome.ERROR
                        || tripped.getOutcome() == SolverOutcome.TIMEOUT);
                String msg = tripped.getDiagnosticTemplates().get(0).formattedMessage();
                Assert.assertTrue("Expected circuit breaker diagnostic, got: " + msg,
                        msg.contains("circuit breaker"));
            }

            // Distinct site (ctx, aBr) must remain unaffected!
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aCmp, aBr), ctx);
                SolverResult ok = solver.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, ok.getOutcome());
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }

    @Test
    public void testAutoCloseableClosesZ3OnNormalAndExceptionPaths() {
        ConstraintSolver normalRef;
        try (ConstraintSolver solver = new ConstraintSolver()) {
            normalRef = solver;
            Assert.assertFalse(solver.isClosed());
        }
        Assert.assertTrue(normalRef.isClosed());
        normalRef.close(); // idempotent

        ConstraintSolver exceptionRef = null;
        boolean caught = false;
        try (ConstraintSolver solver = new ConstraintSolver()) {
            exceptionRef = solver;
            throw new IllegalStateException("simulated exception");
        } catch (IllegalStateException expected) {
            caught = true;
        }
        Assert.assertTrue(caught);
        Assert.assertNotNull(exceptionRef);
        Assert.assertTrue(exceptionRef.isClosed());
    }

    @Test
    public void testShift64By8BitCLWithoutFabricatingVarnode() {
        Address addr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(addr, 0);
        Varnode rax = new Varnode(Utils.getRegisterAddress(0), 8);
        Varnode cl = new Varnode(Utils.getRegisterAddress(8), 1);
        Varnode dst = new Varnode(Utils.getUniqueAddress(0x10), 8);

        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            tmpEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 8), new KSet(64).insert(new AbsVal(3L)), true);
            tmpEnv.set(ALoc.getALoc(Reg.getInstance(), 8, 1), new KSet(8).insert(new AbsVal(4L)), true);
            // Put bogus upper bytes at Reg[9..15] to confirm 64-bit varnoding is NOT fabricated!
            tmpEnv.set(ALoc.getALoc(Reg.getInstance(), 9, 7), new KSet(56).insert(new AbsVal(0x7FL)), true);

            PcodeOp shlOp = new PcodeOp(seq, PcodeOp.INT_LEFT, new Varnode[]{rax, cl}, dst);
            solver.visit_INT_LEFT(shlOp, tmpEnv);
            Expr dstExpr = solver.getALocExprHashMap().get(ALoc.getALoc(dst));
            Assert.assertNotNull(dstExpr);
            com.microsoft.z3.Context z3 = solver.getZ3Context();
            Optimize opt = solver.getOptimize();
            opt.Push();
            opt.Add(z3.mkEq(solver.getALocExprHashMap().get(ALoc.getALoc(rax)), z3.mkBV(3L, 64)));
            opt.Add(z3.mkEq(solver.getALocExprHashMap().get(ALoc.getALoc(cl)), z3.mkBV(4L, 8)));
            Assert.assertEquals(Status.SATISFIABLE, opt.Check(z3.mkEq(dstExpr, z3.mkBV(48L, 64))));
            Assert.assertEquals(Status.UNSATISFIABLE, opt.Check(z3.mkNot(z3.mkEq(dstExpr, z3.mkBV(48L, 64)))));
            opt.Pop();

            KSet res = tmpEnv.get(ALoc.getALoc(dst));
            Assert.assertTrue(res.isSingleton());
            Assert.assertEquals(48L, res.iterator().next().getValue());
        }
    }

    @Test
    public void testSubpieceZeroExtendsUsingThrowByteWhenOutputExceedsLeftBytes() {
        Address addr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(addr, 0);
        Varnode op1 = new Varnode(Utils.getConstantAddress(0x11223344L), 4);
        Varnode throwByte = new Varnode(Utils.getConstantAddress(1L), 4);
        Varnode dst = new Varnode(Utils.getUniqueAddress(0x10), 4);

        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            PcodeOp subpiece = new PcodeOp(seq, PcodeOp.SUBPIECE, new Varnode[]{op1, throwByte}, dst);
            solver.visit_SUBPIECE(subpiece, tmpEnv);
            Expr dstExpr = solver.getALocExprHashMap().get(ALoc.getALoc(dst));
            com.microsoft.z3.Context z3 = solver.getZ3Context();
            Optimize opt = solver.getOptimize();
            Assert.assertEquals(Status.SATISFIABLE, opt.Check(z3.mkEq(dstExpr, z3.mkBV(0x00112233L, 32))));
            Assert.assertEquals(Status.UNSATISFIABLE, opt.Check(z3.mkNot(z3.mkEq(dstExpr, z3.mkBV(0x00112233L, 32)))));
        }
    }

    @Test
    public void testAllFourteenBitvectorVisitorsBindViaDefNotUse() {
        Address addr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(addr, 0);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode r1 = Utils.getRegVarnode("r1");
        Varnode dst = Utils.getRegVarnode("r2");
        Varnode twoByteA = new Varnode(Utils.getRegisterAddress(0), 2);
        Varnode twoByteB = new Varnode(Utils.getRegisterAddress(4), 2);
        Varnode zeroConst = new Varnode(Utils.getConstantAddress(0L), 4);

        int[] opcodes = {
            PcodeOp.INT_NEGATE, PcodeOp.INT_XOR, PcodeOp.INT_AND, PcodeOp.INT_OR,
            PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT,
            PcodeOp.INT_MULT, PcodeOp.INT_DIV, PcodeOp.INT_REM, PcodeOp.INT_SDIV, PcodeOp.INT_SREM,
            PcodeOp.PIECE, PcodeOp.SUBPIECE
        };
        for (int opcode : opcodes) {
            try (ConstraintSolver solver = new ConstraintSolver()) {
                AbsEnv tmpEnv = new AbsEnv();
                com.microsoft.z3.Context z3 = solver.getZ3Context();
                BitVecExpr stale = z3.mkBVConst("stale", 32);
                solver.getALocExprHashMap().put(ALoc.getALoc(dst), stale);
                solver.getOptimize().Add(z3.mkEq(stale, z3.mkBV(99, 32)));

                Varnode[] inputs;
                if (opcode == PcodeOp.INT_NEGATE) {
                    inputs = new Varnode[]{r0};
                } else if (opcode == PcodeOp.PIECE) {
                    inputs = new Varnode[]{twoByteA, twoByteB};
                } else if (opcode == PcodeOp.SUBPIECE) {
                    inputs = new Varnode[]{r0, zeroConst};
                } else {
                    inputs = new Varnode[]{r0, r1};
                }
                PcodeOp op = new PcodeOp(seq, opcode, inputs, dst);
                solver.visit(op, tmpEnv);
                Expr rebound = solver.getALocExprHashMap().get(ALoc.getALoc(dst));
                Assert.assertNotNull("Opcode " + opcode + " must bind dst", rebound);
                Assert.assertNotSame("Opcode " + opcode + " must bind via Def, not stale Use", stale, rebound);
            }
        }
    }

    @Test
    public void testVisitLoadWritableDataDoesNotEmitConstantEquality() {
        int txId = program.startTransaction("writable data");
        try {
            MemoryBlock mem = programBuilder.createMemory(".data", "0x4000", 0x1000);
            mem.setRead(true);
            mem.setWrite(true);
            mem.putBytes(Utils.getDefaultAddress(0x4000), Utils.fromHexString("44332211"));
        } catch (MemoryAccessException e) {
            Assert.fail(e.getMessage());
        } finally {
            program.endTransaction(txId, true);
        }

        Address instrAddr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instrAddr, 0);
        Varnode[] in = {
            new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()),
            new Varnode(Utils.getConstantAddress(0x4000), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = Utils.getRegVarnode("r1");
        PcodeOp loadOp = new PcodeOp(seq, PcodeOp.LOAD, in, out);

        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            solver.visit_LOAD(loadOp, tmpEnv);
            Expr expr = solver.getALocExprHashMap().get(regALoc("r1"));
            Assert.assertNotNull(expr);
            com.microsoft.z3.Context z3 = solver.getZ3Context();
            Assert.assertEquals(Status.SATISFIABLE,
                    solver.getOptimize().Check(z3.mkNot(z3.mkEq(expr, z3.mkBV(0x11223344L, 32)))));
        }
    }

    @Test
    public void testVisitLoadAndStoreGuardBeforeMutatingSymbols() {
        Address instrAddr = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instrAddr, 0);
        Varnode spaceId = new Varnode(Utils.getConstantAddress(0), 4);
        Varnode ptrReg = Utils.getRegVarnode("r0");
        Varnode src1Byte = new Varnode(Utils.getRegisterAddress(4), 1);

        // Skipped STORE (TOP ptr): must NOT mutate aLocExprHashMap or emit constraints!
        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            tmpEnv.set(regALoc("r0"), KSet.getTop(), true);
            PcodeOp storeOp = new PcodeOp(seq, PcodeOp.STORE, new Varnode[]{spaceId, ptrReg, src1Byte}, null);
            solver.visit_STORE(storeOp, tmpEnv);
            Assert.assertTrue(solver.getALocExprHashMap().isEmpty());
            Assert.assertEquals(0, solver.getConstraints().length);
        }

        // Valid STORE of TOP 1-byte src into writable .data via 4-byte ptr: ptrALoc must have len 1 (src.getSize())!
        int txId = program.startTransaction("store size test");
        try {
            MemoryBlock mem = programBuilder.createMemory(".data", "0x5000", 0x1000);
            mem.setRead(true);
            mem.setWrite(true);
        } finally {
            program.endTransaction(txId, true);
        }
        try (ConstraintSolver solver = new ConstraintSolver()) {
            AbsEnv tmpEnv = new AbsEnv();
            tmpEnv.set(regALoc("r0"), new KSet(32).insert(new AbsVal(0x5000L)), true);
            PcodeOp storeOp = new PcodeOp(seq, PcodeOp.STORE, new Varnode[]{spaceId, ptrReg, src1Byte}, null);
            solver.visit_STORE(storeOp, tmpEnv);
            ALoc oneByteTarget = ALoc.getALoc(Global.getInstance(), 0x5000L, 1);
            ALoc fourByteTarget = ALoc.getALoc(Global.getInstance(), 0x5000L, 4);
            Assert.assertNotNull(solver.getALocExprHashMap().get(oneByteTarget));
            Assert.assertNull(solver.getALocExprHashMap().get(fourByteTarget));
        }
    }

    @Test
    public void testFrozenPcodeViewPreferredOverInstructionGetPcode() {
        FlatProgramAPI origFlatApi = GlobalState.flatAPI;
        Address aCmp = Utils.getDefaultAddress(0x1000);
        Address aBr = Utils.getDefaultAddress(0x1004);
        Address target = Utils.getDefaultAddress(0x1020);
        Varnode r0 = Utils.getRegVarnode("r0");
        Varnode zf = new Varnode(Utils.getRegisterAddress(0x60), 1);

        PcodeOp slessOp = new PcodeOp(new SequenceNumber(aCmp, 0), PcodeOp.INT_SLESS,
                new Varnode[]{r0, new Varnode(Utils.getConstantAddress(3), 4)}, zf);
        PcodeOp brOp = new PcodeOp(new SequenceNumber(aBr, 0), PcodeOp.CBRANCH,
                new Varnode[]{new Varnode(target, 4), zf}, null);

        Function fn = Mockito.mock(Function.class);
        Mockito.when(fn.getEntryPoint()).thenReturn(aCmp);
        Context ctx = Mockito.mock(Context.class);
        Mockito.when(ctx.getFunction()).thenReturn(fn);
        Mockito.when(ctx.getCallString()).thenReturn(new long[0]);
        Mockito.when(ctx.getValueBefore(Mockito.any(Address.class))).thenReturn(new AbsEnv());

        FlatProgramAPI mockApi = Mockito.mock(FlatProgramAPI.class);
        Mockito.when(mockApi.getAddressFactory()).thenReturn(origFlatApi.getAddressFactory());
        Mockito.when(mockApi.getFunctionContaining(Mockito.any(Address.class))).thenReturn(fn);
        Mockito.when(mockApi.getInstructionAt(aCmp)).thenReturn(mockInst(aCmp, slessOp));
        Mockito.when(mockApi.getInstructionAt(aBr)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aCmp)).thenReturn(mockInst(aBr, brOp));
        Mockito.when(mockApi.getInstructionAfter(aBr)).thenReturn(null);
        GlobalState.flatAPI = mockApi;

        try {
            FrozenPcodeView view = new FrozenPcodeView(mockApi);
            RunSession session = buildRunSession(true, 1000L, 10000L);
            try (ConstraintSolver solver = new ConstraintSolver(session, view)) {
                solver.initialize(new AddressRangeImpl(aCmp, aBr), ctx);
                SolverResult res = solver.solveWithResult(aBr, true);
                Assert.assertEquals(SolverOutcome.SAT_PRUNED, res.getOutcome());
                Assert.assertTrue(view.containsAddress(aCmp));
                Assert.assertTrue(view.containsAddress(aBr));
            }
        } finally {
            GlobalState.flatAPI = origFlatApi;
        }
    }
}


