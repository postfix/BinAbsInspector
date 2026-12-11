package com.bai.fixtures.puredex;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

public final class CryptoTlsHelper {

    public static byte[] runWeakCrypto() {
        try {
            Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
            byte[] keyBytes = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
            SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
            ecb.init(Cipher.ENCRYPT_MODE, key);
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] digest = md5.digest(keyBytes);
            IvParameterSpec staticIv = new IvParameterSpec(new byte[16]);
            return ecb.doFinal(digest != null ? digest : staticIv.getIV());
        } catch (Exception e) {
            return new byte[0];
        }
    }

    public static byte[] runStrongCrypto() {
        try {
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            byte[] keyBytes = new byte[16];
            byte[] ivBytes = new byte[12];
            SecureRandom rng = new SecureRandom();
            rng.nextBytes(keyBytes);
            rng.nextBytes(ivBytes);
            gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, ivBytes));
            return gcm.doFinal("hello".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new byte[0];
        }
    }

    public static X509TrustManager insecureTrustManager() {
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    public static HostnameVerifier insecureHostnameVerifier() {
        return new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        };
    }
}
