package com.bai.fixtures.jnioverflow;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class MainActivity extends Activity {

    static {
        System.loadLibrary("parser");
    }

    public native void parseNative(String data);

    public native void parseSafe(String data);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent intent = getIntent();
        if (intent != null) {
            String payload = intent.getStringExtra("payload");
            if (payload != null) {
                parseNative(payload);
            }
        }
        parseSafe("constant-benign-input");
    }
}
