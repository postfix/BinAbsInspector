package com.bai.fixtures.puredex;

import android.app.Activity;
import android.os.Bundle;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        CryptoTlsHelper.runWeakCrypto();
        CryptoTlsHelper.runStrongCrypto();
    }
}
