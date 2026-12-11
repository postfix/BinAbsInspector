package com.bai.fixtures.puredex;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.os.Bundle;

public class IntentRedirectionActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent incoming = getIntent();
        if (incoming != null) {
            // Positive CWE-927: untrusted nested Intent passed to startActivity
            Intent next = incoming.getParcelableExtra("next_intent");
            if (next != null) {
                startActivity(next);
            }
            // Benign counterpart: explicit component on own package
            Intent safe = new Intent();
            safe.setComponent(new ComponentName(this, SafeTargetActivity.class));
            startActivity(safe);
        }
    }
}
