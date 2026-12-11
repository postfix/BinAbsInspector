package com.bai.fixtures.shadowed;

import android.app.Activity;
import android.os.Bundle;

public class ShadowedTarget extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
    }

    public int secondDexShadowed() {
        return 2;
    }
}
