package com.bai.fixtures.callbacks;

import android.app.Activity;
import android.os.Bundle;

public class CallbackActivity extends Activity {

    static {
        System.loadLibrary("callbacks");
        System.loadLibrary("support_math");
    }

    public int countField = 1;

    public void onJavaCallback(String msg) {
        countField = msg != null ? msg.length() : 0;
    }

    public native void triggerCallbacks(String input);

    public native int readAndMutateFields();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String payload = getIntent() != null ? getIntent().getStringExtra("cb") : "init";
        triggerCallbacks(payload);
        readAndMutateFields();
    }
}
