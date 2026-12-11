package com.bai.fixtures.abi;

import android.app.Activity;
import android.os.Bundle;

public class AbiActivity extends Activity {

    static {
        System.loadLibrary("foo");
    }

    public native int fooValue();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        fooValue();
    }
}
