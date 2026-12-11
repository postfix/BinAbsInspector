package com.bai.fixtures.multidex;

import android.app.Activity;
import android.os.Bundle;

public class Dex1Main extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String arg = getIntent() != null ? getIntent().getStringExtra("k") : "v";
        Dex2Helper.formatValue(arg);
    }
}
