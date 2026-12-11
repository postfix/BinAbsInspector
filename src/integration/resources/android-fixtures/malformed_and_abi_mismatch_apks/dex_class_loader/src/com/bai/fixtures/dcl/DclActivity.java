package com.bai.fixtures.dcl;

import android.app.Activity;
import android.os.Bundle;
import dalvik.system.DexClassLoader;

public class DclActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String dexPath = getIntent() != null ? getIntent().getStringExtra("dex") : "/data/local/tmp/dyn.dex";
        if (dexPath != null) {
            DexClassLoader loader = new DexClassLoader(
                    dexPath,
                    getCacheDir().getAbsolutePath(),
                    null,
                    getClassLoader());
            if (loader != null) {
                loader.toString();
            }
        }
    }
}
