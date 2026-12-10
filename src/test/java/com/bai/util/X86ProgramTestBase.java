package com.bai.util;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import java.util.ArrayList;
import java.util.List;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;

/**
 * Reusable test base creating x86-64 SysV ELF, x86-64 Win64 PE, and x86-32 Win32 PE
 * {@link ProgramBuilder} instances without mutating production code.
 */
public abstract class X86ProgramTestBase extends AbstractGhidraHeadlessIntegrationTest {

    private final List<ProgramBuilder> createdBuilders = new ArrayList<>();
    private Config origConfig;

    @BeforeClass
    public static void initX86TestLogging() {
        if (GlobalState.config == null) {
            GlobalState.config = new Config();
        }
        Logging.init();
    }

    @Before
    public void setUpX86Base() {
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
    }

    @After
    public void tearDownX86Base() {
        GlobalState.resetAll();
        GlobalState.config = origConfig;
        for (int i = createdBuilders.size() - 1; i >= 0; i--) {
            createdBuilders.get(i).dispose();
        }
        createdBuilders.clear();
    }

    /**
     * Creates a little-endian x86-64 System V ELF program ({@code x86:LE:64:default}, {@code gcc}).
     */
    protected ProgramBuilder createSysV64Program(String name) throws Exception {
        return createProgram(name, "x86:LE:64:default", "gcc");
    }

    /**
     * Creates a little-endian x86-64 Windows PE program ({@code x86:LE:64:default}, {@code windows}).
     */
    protected ProgramBuilder createWin64Program(String name) throws Exception {
        return createProgram(name, "x86:LE:64:default", "windows");
    }

    /**
     * Creates a little-endian x86-32 Windows PE program ({@code x86:LE:32:default}, {@code windows}).
     */
    protected ProgramBuilder createWin32Program(String name) throws Exception {
        return createProgram(name, "x86:LE:32:default", "windows");
    }

    /**
     * Creates a little-endian x86-32 ELF program ({@code x86:LE:32:default}, {@code gcc}).
     */
    protected ProgramBuilder createElf32Program(String name) throws Exception {
        return createProgram(name, "x86:LE:32:default", "gcc");
    }

    private ProgramBuilder createProgram(String name, String languageId, String cspecId) throws Exception {
        ProgramBuilder builder = new ProgramBuilder(name, languageId, cspecId, this);
        createdBuilders.add(builder);
        return builder;
    }

    /**
     * Allocates a {@code .text} executable memory block in {@code builder} inside a guarded transaction.
     */
    protected MemoryBlock createExecutableMemory(ProgramBuilder builder, String addressHex, int size) {
        Program program = builder.getProgram();
        int txId = program.startTransaction("Create executable memory");
        boolean commit = false;
        try {
            MemoryBlock block = builder.createMemory(".text", addressHex, size);
            block.setExecute(true);
            commit = true;
            return block;
        } finally {
            program.endTransaction(txId, commit);
        }
    }

    /**
     * Binds {@link GlobalState#currentProgram}, {@link GlobalState#flatAPI}, and {@link GlobalState#arch}.
     */
    protected void bindGlobalState(Program program) {
        GlobalState.currentProgram = program;
        GlobalState.flatAPI = new FlatProgramAPI(program);
        GlobalState.arch = new Architecture(program);
    }
}
