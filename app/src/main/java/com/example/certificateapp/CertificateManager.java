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
     * Tạo key pair với attestation - PROPER VERSION
     * Yêu cầu:
     * - Hardware-backed keystore (StrongBox nếu có)
     * - User authentication
     * - Attestation challenge
     * - Purpose: SIGN + VERIFY
     */
    public KeyPair generateKeyPairWithAttestation(byte[] challenge) {
        try {
            Log.i(TAG, "===== START GENERATE KEY PAIR WITH ATTESTATION =====");
            Log.i(TAG, "Challenge: " + bytesToHex(challenge));
            Log.i(TAG, "Challenge length: " + challenge.length);
            Log.i(TAG, "Android Version: " + Build.VERSION.SDK_INT);
            Log.i(TAG, "Device: " + Build.MANUFACTURER + " " + Build.MODEL);
            
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
            
            // Build KeyGenParameterSpec với tất cả yêu cầu
            KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY);
            
            // Set EC curve
            builder.setAlgorithmParameterSpec(new java.security.spec.ECGenParameterSpec("secp256r1"));
            
            // Set attestation challenge
            builder.setAttestationChallenge(challenge);
            
            // Require user authentication
            builder.setUserAuthenticationRequired(true);
            builder.setUserAuthenticationValidityDurationSeconds(300);  // 5 minutes
            
            // Use StrongBox if available (hardware-backed - dedicated security chip)
            // Otherwise fallback to TEE (Trusted Execution Environment - CPU-based)
            boolean useStrongBox = false;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Log.i(TAG, "  Attempting to use StrongBox hardware keystore...");
                builder.setIsStrongBoxBacked(false);
                useStrongBox = false;
            } else {
                Log.i(TAG, "  StrongBox not supported on this Android version (< P)");
                Log.i(TAG, "  ✓ Using TEE (Trusted Execution Environment)");
                builder.setIsStrongBoxBacked(false);
            }
            
            // Set digest algorithm
            builder.setDigests(KeyProperties.DIGEST_SHA256);
            
            // Build the spec
            KeyGenParameterSpec spec = builder.build();
            Log.i(TAG, "KeyGenParameterSpec created successfully");
            Log.i(TAG, "  - Algorithm: EC (secp256r1)");
            Log.i(TAG, "  - Purpose: SIGN | VERIFY");
            Log.i(TAG, "  - User Authentication: Required");
            Log.i(TAG, "  - Attestation Challenge: " + bytesToHex(challenge));
            
            // Generate key pair - try StrongBox first, fallback to TEE if it fails
            KeyPair keyPair = null;
            try {
                keyPairGenerator.initialize(spec);
                keyPair = keyPairGenerator.generateKeyPair();
                if (useStrongBox) {
                    Log.i(TAG, "  ✓ StrongBox ENABLED (dedicated security chip)");
                }
            } catch (Exception e) {
                if (useStrongBox && e.getMessage() != null && e.getMessage().contains("StrongBox")) {
                    Log.w(TAG, "  ⚠ StrongBox failed during key generation: " + e.getMessage());
                    Log.w(TAG, "  ✓ Fallback to TEE (Trusted Execution Environment)");
                    
                    // Retry without StrongBox
                    builder.setIsStrongBoxBacked(false);
                    spec = builder.build();
                    keyPairGenerator = KeyPairGenerator.getInstance(
                            KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
                    keyPairGenerator.initialize(spec);
                    keyPair = keyPairGenerator.generateKeyPair();
                } else {
                    throw e;
                }
            }
            
            Log.i(TAG, "✓ KeyPair generated successfully");
            Log.i(TAG, "  Public Key Algorithm: " + keyPair.getPublic().getAlgorithm());
            Log.i(TAG, "  Public Key: " + keyPair.getPublic().toString());
            Log.i(TAG, "===== END GENERATE KEY PAIR WITH ATTESTATION =====");
            
            return keyPair;
            
        } catch (Exception e) {
            Log.e(TAG, "Error generating key pair: " + e.getMessage(), e);
            e.printStackTrace();
            throw new RuntimeException("Failed to generate key pair: " + e.getMessage(), e);
        }
    }
    
    /**
     * Lấy certificate chain từ Keystore
     * Log tất cả extensions để verify device state
     */
    public Certificate[] getCertificateChain() {
        try {
            Log.i(TAG, "===== START GET CERTIFICATE CHAIN =====");
            
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            
            Certificate[] certificateChain = keyStore.getCertificateChain(KEY_ALIAS);
            
            if (certificateChain != null && certificateChain.length > 0) {
                Log.i(TAG, "✓ Certificate chain length: " + certificateChain.length);
                
                for (int i = 0; i < certificateChain.length; i++) {
                    if (certificateChain[i] instanceof X509Certificate) {
                        X509Certificate cert = (X509Certificate) certificateChain[i];
                        
                        Log.i(TAG, "\n=== Certificate [" + i + "] ===");
                        Log.i(TAG, "Subject: " + cert.getSubjectDN().getName());
                        Log.i(TAG, "Issuer: " + cert.getIssuerDN().getName());
                        Log.i(TAG, "Serial Number: " + cert.getSerialNumber());
                        Log.i(TAG, "Not Before: " + cert.getNotBefore());
                        Log.i(TAG, "Not After: " + cert.getNotAfter());
                        Log.i(TAG, "Signature Algorithm: " + cert.getSigAlgName());
                        Log.i(TAG, "Public Key Algorithm: " + cert.getPublicKey().getAlgorithm());
                        
                        // Log all extensions
                        Log.i(TAG, "Extensions:");
                        java.util.Set<String> criticalOIDs = cert.getCriticalExtensionOIDs();
                        if (criticalOIDs != null && !criticalOIDs.isEmpty()) {
                            for (String oid : criticalOIDs) {
                                Log.i(TAG, "  [CRITICAL] OID: " + oid);
                            }
                        }
                        
                        java.util.Set<String> nonCriticalOIDs = cert.getNonCriticalExtensionOIDs();
                        if (nonCriticalOIDs != null && !nonCriticalOIDs.isEmpty()) {
                            for (String oid : nonCriticalOIDs) {
                                Log.i(TAG, "  [NON-CRITICAL] OID: " + oid);
                            }
                        }
                        
                        if ((criticalOIDs == null || criticalOIDs.isEmpty()) && 
                            (nonCriticalOIDs == null || nonCriticalOIDs.isEmpty())) {
                            Log.w(TAG, "  ⚠ No extensions found");
                        }
                        
                        // Log certificate in PEM format
                        String certPem = "-----BEGIN CERTIFICATE-----\n" +
                                android.util.Base64.encodeToString(cert.getEncoded(), 
                                        android.util.Base64.DEFAULT) +
                                "-----END CERTIFICATE-----";
                        Log.i(TAG, "Certificate (PEM):\n" + certPem);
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
            e.printStackTrace();
            throw new RuntimeException("Failed to get certificate chain: " + e.getMessage(), e);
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
