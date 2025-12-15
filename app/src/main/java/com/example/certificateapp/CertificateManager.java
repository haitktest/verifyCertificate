package com.example.certificateapp;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;

import androidx.annotation.RequiresApi;

import java.io.ByteArrayOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;

@RequiresApi(api = Build.VERSION_CODES.TIRAMISU)
public class CertificateManager {
    
    private static final String TAG = "CertificateManager";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "attestation_key";
    private Context context;
    
    public CertificateManager(Context context) {
        this.context = context;
    }
    
    /**
     * Tạo key pair với attestation
     */
    public KeyPair generateKeyPairWithAttestation(byte[] challenge) {
        try {
            Log.i(TAG, "===== START GENERATE KEY PAIR WITH ATTESTATION =====");
            Log.i(TAG, "Challenge: " + bytesToHex(challenge));
            Log.i(TAG, "Challenge length: " + challenge.length);
            
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
            
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(new java.security.spec.ECGenParameterSpec("secp256r1"))
                    .setAttestationChallenge(challenge)
                    .setIsStrongBoxBacked(false)
                    .setUserAuthenticationRequired(false)
                    .build();
            
            Log.i(TAG, "KeyGenParameterSpec created successfully");
            
            keyPairGenerator.initialize(spec);
            KeyPair keyPair = keyPairGenerator.generateKeyPair();
            
            Log.i(TAG, "KeyPair generated successfully");
            Log.i(TAG, "Public Key: " + keyPair.getPublic().toString());
            Log.i(TAG, "===== END GENERATE KEY PAIR WITH ATTESTATION =====");
            
            return keyPair;
            
        } catch (Exception e) {
            Log.e(TAG, "Error generating key pair: " + e.getMessage(), e);
            throw new RuntimeException("Failed to generate key pair", e);
        }
    }
    
    /**
     * Lấy certificate chain từ Keystore
     */
    public Certificate[] getCertificateChain() {
        try {
            Log.i(TAG, "===== START GET CERTIFICATE CHAIN =====");
            
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            
            Certificate[] certificateChain = keyStore.getCertificateChain(KEY_ALIAS);
            
            if (certificateChain != null && certificateChain.length > 0) {
                Log.i(TAG, "Certificate chain length: " + certificateChain.length);
                
                for (int i = 0; i < certificateChain.length; i++) {
                    if (certificateChain[i] instanceof X509Certificate) {
                        X509Certificate cert = (X509Certificate) certificateChain[i];
                        Log.i(TAG, "Certificate [" + i + "]:");
                        Log.i(TAG, "  Subject: " + cert.getSubjectDN().getName());
                        Log.i(TAG, "  Issuer: " + cert.getIssuerDN().getName());
                        Log.i(TAG, "  Not Before: " + cert.getNotBefore());
                        Log.i(TAG, "  Not After: " + cert.getNotAfter());
                        
                        // Log certificate in PEM format
                        String certPem = "-----BEGIN CERTIFICATE-----\n" +
                                android.util.Base64.encodeToString(cert.getEncoded(), 
                                        android.util.Base64.DEFAULT) +
                                "-----END CERTIFICATE-----";
                        Log.i(TAG, "  PEM:\n" + certPem);
                    }
                }
                
                Log.i(TAG, "===== END GET CERTIFICATE CHAIN =====");
                return certificateChain;
            } else {
                Log.e(TAG, "No certificate chain found");
                return null;
            }
            
        } catch (Exception e) {
            Log.e(TAG, "Error getting certificate chain: " + e.getMessage(), e);
            throw new RuntimeException("Failed to get certificate chain", e);
        }
    }
    
    /**
     * Tạo certificate array từ challenge
     */
    public Certificate[] createCertificateArray(byte[] challenge) {
        try {
            Log.i(TAG, "===== START CREATE CERTIFICATE ARRAY =====");
            Log.i(TAG, "Input Challenge: " + bytesToHex(challenge));
            
            // Generate key pair with attestation
            generateKeyPairWithAttestation(challenge);
            
            // Get certificate chain from keystore
            Certificate[] certificateChain = getCertificateChain();
            
            if (certificateChain != null) {
                Log.i(TAG, "Certificate array created successfully with " + certificateChain.length + " certificates");
                Log.i(TAG, "===== END CREATE CERTIFICATE ARRAY =====");
                return certificateChain;
            } else {
                Log.e(TAG, "Failed to create certificate array - no certificates found");
                throw new RuntimeException("No certificates generated");
            }
            
        } catch (Exception e) {
            Log.e(TAG, "Error creating certificate array: " + e.getMessage(), e);
            throw new RuntimeException("Failed to create certificate array", e);
        }
    }
    
    /**
     * Convert bytes to hex string
     */
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
    
    /**
     * Generate random challenge
     */
    public static byte[] generateChallenge(int length) {
        Log.i(TAG, "===== GENERATE RANDOM CHALLENGE =====");
        byte[] challenge = new byte[length];
        new java.security.SecureRandom().nextBytes(challenge);
        Log.i(TAG, "Generated challenge of length: " + length);
        Log.i(TAG, "Challenge hex: " + bytesToHex(challenge));
        Log.i(TAG, "===== END GENERATE RANDOM CHALLENGE =====");
        return challenge;
    }
    
}
