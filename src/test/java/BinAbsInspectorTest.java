import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bai.util.Config;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.Mockito;

public class BinAbsInspectorTest {

    private FlatProgramAPI origFlatApi;
    private Config origConfig;

    @BeforeClass
    public static void initClass() {
        GlobalState.config = new Config();
        Logging.init();
    }

    @Before
    public void setUp() {
        origFlatApi = GlobalState.flatAPI;
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
    }

    @After
    public void tearDown() {
        GlobalState.flatAPI = origFlatApi;
        GlobalState.config = origConfig;
    }

    @Test
    public void testAnalyzeFromAddressReturnsFalseWhenEntryAddressIsNull() {
        FlatProgramAPI mockFlatApi = Mockito.mock(FlatProgramAPI.class);
        GlobalState.flatAPI = mockFlatApi;

        BinAbsInspector script = new BinAbsInspector();
        Assert.assertFalse(script.analyzeFromAddress(null));
        verify(mockFlatApi, never()).getFunctionAt(any());
    }

    @Test
    public void testAnalyzeFromAddressReturnsFalseWhenEntryFunctionIsNull() {
        FlatProgramAPI mockFlatApi = Mockito.mock(FlatProgramAPI.class);
        Address addr = Mockito.mock(Address.class);
        when(mockFlatApi.getFunctionAt(addr)).thenReturn(null);
        GlobalState.flatAPI = mockFlatApi;

        BinAbsInspector script = new BinAbsInspector();
        Assert.assertFalse(script.analyzeFromAddress(addr));
        verify(mockFlatApi).getFunctionAt(addr);
    }
}
