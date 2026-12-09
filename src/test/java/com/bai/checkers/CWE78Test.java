package com.bai.checkers;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bai.util.ARMProgramTestBase;
import com.bai.util.GlobalState;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import org.junit.Test;
import org.mockito.Mockito;

public class CWE78Test extends ARMProgramTestBase {

    @Test
    public void testDefineExecSignatureClosesTransactionOnException() {
        Program origProgram = GlobalState.currentProgram;
        Program mockProgram = Mockito.mock(Program.class);
        when(mockProgram.startTransaction("define signature")).thenReturn(42);

        Function mockFunction = Mockito.mock(Function.class);
        when(mockFunction.getParameters()).thenReturn(new Parameter[0]);
        when(mockFunction.getEntryPoint()).thenThrow(new RuntimeException("boom"));

        GlobalState.currentProgram = mockProgram;
        try {
            new CWE78().defineExecSignature(mockFunction, "system", 1);
            verify(mockProgram).startTransaction("define signature");
            verify(mockProgram).endTransaction(42, false);
        } finally {
            GlobalState.currentProgram = origProgram;
        }
    }

    @Test
    public void testDefineExecSignatureSkipsWhenParameterCountMatches() {
        Program origProgram = GlobalState.currentProgram;
        Program mockProgram = Mockito.mock(Program.class);

        Function mockFunction = Mockito.mock(Function.class);
        when(mockFunction.getParameters()).thenReturn(new Parameter[]{Mockito.mock(Parameter.class)});

        GlobalState.currentProgram = mockProgram;
        try {
            new CWE78().defineExecSignature(mockFunction, "system", 1);
            verify(mockProgram, never()).startTransaction(anyString());
            verify(mockProgram, never()).endTransaction(anyInt(), anyBoolean());
        } finally {
            GlobalState.currentProgram = origProgram;
        }
    }
}
