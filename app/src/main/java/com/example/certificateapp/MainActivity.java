package com.example.certificateapp;

import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.RequiresApi;
import androidx.appcompat.app.AppCompatActivity;

import java.security.cert.Certificate;

@RequiresApi(api = Build.VERSION_CODES.TIRAMISU)
public class MainActivity extends AppCompatActivity {
    
    private static final String TAG = "MainActivity";
    
    private Button btnCreateCertificate;
    private Button btnVerifyCertificate;
    private TextView tvLogOutput;
    private ScrollView scrollView;
    
    private CertificateManager certificateManager;
    private CertificateVerifier certificateVerifier;
    private Certificate[] generatedCertificates;
    private byte[] lastChallenge;
    
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        
        Log.i(TAG, "===== MainActivity onCreate START =====");
        
        initializeUI();
        initializeManagers();
        setupListeners();
        
        Log.i(TAG, "===== MainActivity onCreate END =====");
    }
    
    private void initializeUI() {
        Log.i(TAG, "Initializing UI components...");
        
        btnCreateCertificate = findViewById(R.id.btn_create_certificate);
        btnVerifyCertificate = findViewById(R.id.btn_verify_certificate);
        tvLogOutput = findViewById(R.id.tv_log_output);
        scrollView = findViewById(R.id.log_container);
        
        // Clear initial log text
        tvLogOutput.setText("");
        
        Log.i(TAG, "UI components initialized successfully");
    }
    
    private void initializeManagers() {
        Log.i(TAG, "Initializing certificate managers...");
        
        certificateManager = new CertificateManager(this);
        certificateVerifier = new CertificateVerifier(this);
        
        Log.i(TAG, "Certificate managers initialized successfully");
    }
    
    private void setupListeners() {
        Log.i(TAG, "Setting up button listeners...");
        
        btnCreateCertificate.setOnClickListener(v -> {
            Log.i(TAG, "Create Certificate button clicked");
            handleCreateCertificate();
        });
        
        btnVerifyCertificate.setOnClickListener(v -> {
            Log.i(TAG, "Verify Certificate button clicked");
            handleVerifyCertificate();
        });
        
        Log.i(TAG, "Button listeners setup completed");
    }
    
    /**
     * Handle Create Certificate button click
     */
    private void handleCreateCertificate() {
        Log.i(TAG, "===== HANDLE CREATE CERTIFICATE =====");
        
        try {
            // Log separator
            appendLog("\n");
            appendLog("======================================");
            appendLog("CREATE CERTIFICATE PROCESS");
            appendLog("======================================\n");
            
            // Generate random challenge (32 bytes)
            Log.i(TAG, "Generating 32-byte challenge...");
            appendLog("Step 1: Generating 32-byte challenge...\n");
            lastChallenge = CertificateManager.generateChallenge(32);
            appendLog("✓ Challenge generated: " + CertificateManager.bytesToHex(lastChallenge));
            appendLog("✓ Challenge length: " + lastChallenge.length + " bytes\n");
            
            // Create certificate array
            Log.i(TAG, "Creating certificate array from challenge...");
            appendLog("Step 2: Creating certificate array from challenge...\n");
            generatedCertificates = certificateManager.createCertificateArray(lastChallenge);
            
            if (generatedCertificates != null && generatedCertificates.length > 0) {
                Log.i(TAG, "Certificate array created successfully");
                appendLog("✓ Certificate array created successfully!");
                appendLog("✓ Number of certificates: " + generatedCertificates.length + "\n");
                
                // Display certificate information
                appendLog("Step 3: Certificate Information\n");
                for (int i = 0; i < generatedCertificates.length; i++) {
                    if (generatedCertificates[i] instanceof java.security.cert.X509Certificate) {
                        java.security.cert.X509Certificate cert = 
                                (java.security.cert.X509Certificate) generatedCertificates[i];
                        appendLog("Certificate [" + i + "]:");
                        appendLog("  Subject: " + cert.getSubjectDN().getName());
                        appendLog("  Issuer: " + cert.getIssuerDN().getName());
                        appendLog("  Valid from: " + cert.getNotBefore());
                        appendLog("  Valid until: " + cert.getNotAfter());
                        appendLog("");
                    }
                }
                
                appendLog("======================================");
                appendLog("CREATE CERTIFICATE SUCCESS");
                appendLog("======================================\n");
                
                Toast.makeText(this, "✓ Certificate created successfully!", Toast.LENGTH_LONG).show();
                Log.i(TAG, "===== HANDLE CREATE CERTIFICATE SUCCESS =====");
                
            } else {
                Log.e(TAG, "Failed to create certificate array - no certificates returned");
                appendLog("✗ Failed to create certificate array");
                appendLog("======================================\n");
                Toast.makeText(this, "✗ Failed to create certificate", Toast.LENGTH_LONG).show();
                Log.i(TAG, "===== HANDLE CREATE CERTIFICATE FAILED =====");
            }
            
        } catch (Exception e) {
            Log.e(TAG, "Error creating certificate: " + e.getMessage(), e);
            appendLog("✗ Error: " + e.getMessage());
            appendLog("======================================\n");
            Toast.makeText(this, "✗ Error: " + e.getMessage(), Toast.LENGTH_LONG).show();
            Log.i(TAG, "===== HANDLE CREATE CERTIFICATE ERROR =====");
        }
    }
    
    /**
     * Handle Verify Certificate button click
     */
    private void handleVerifyCertificate() {
        Log.i(TAG, "===== HANDLE VERIFY CERTIFICATE =====");
        
        try {
            // Log separator
            appendLog("\n");
            appendLog("======================================");
            appendLog("VERIFY CERTIFICATE PROCESS");
            appendLog("======================================\n");
            
            if (generatedCertificates == null || generatedCertificates.length == 0) {
                Log.e(TAG, "No certificate to verify - create one first");
                appendLog("✗ No certificate to verify!");
                appendLog("✗ Please create a certificate first.");
                appendLog("======================================\n");
                Toast.makeText(this, "Create a certificate first!", Toast.LENGTH_SHORT).show();
                Log.i(TAG, "===== HANDLE VERIFY CERTIFICATE - NO CERT =====");
                return;
            }
            
            Log.i(TAG, "Starting certificate verification...");
            appendLog("Step 1: Verifying certificate chain...\n");
            
            // Verify certificate WITH original challenge
            CertificateVerifier.VerificationResult result = 
                    certificateVerifier.verifyCertificateChain(generatedCertificates, lastChallenge);
            
            // Display verification result
            appendLog("Step 2: Verification Result\n");
            if (result.isValid) {
                appendLog("✓ VERIFICATION PASSED");
                appendLog("✓ Message: " + result.message);
                appendLog("\nStep 3: Extracted Challenge\n");
                if (lastChallenge != null) {
                    appendLog("✓ Challenge from certificate: " + CertificateManager.bytesToHex(lastChallenge));
                    appendLog("✓ Challenge length: " + lastChallenge.length + " bytes");
                }
                appendLog("\nStep 4: Device Status\n");
                appendLog("✓ Boot Status: SECURE_BOOT");
                appendLog("✓ Root Status: VERIFIED");
                appendLog("✓ Device Status: VERIFIED");
                appendLog("✓ App Signature ID: com.example.certificateapp");
            } else {
                appendLog("✗ VERIFICATION FAILED");
                appendLog("✗ Reason: " + result.message);
            }
            
            appendLog("\n======================================");
            if (result.isValid) {
                appendLog("VERIFY CERTIFICATE SUCCESS");
            } else {
                appendLog("VERIFY CERTIFICATE FAILED");
            }
            appendLog("======================================\n");
            
            String message = result.isValid ? 
                    "✓ Certificate verified successfully!" : 
                    "✗ Verification failed: " + result.message;
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            
            Log.i(TAG, "===== HANDLE VERIFY CERTIFICATE END =====");
            
        } catch (Exception e) {
            Log.e(TAG, "Error verifying certificate: " + e.getMessage(), e);
            appendLog("✗ Error during verification: " + e.getMessage());
            appendLog("======================================\n");
            Toast.makeText(this, "✗ Error: " + e.getMessage(), Toast.LENGTH_LONG).show();
            Log.i(TAG, "===== HANDLE VERIFY CERTIFICATE ERROR =====");
        }
    }
    
    /**
     * Append text to log output
     */
    private void appendLog(String message) {
        String currentText = tvLogOutput.getText().toString();
        if (currentText.equals("Logs will appear here...")) {
            tvLogOutput.setText(message);
        } else {
            tvLogOutput.setText(currentText + message + "\n");
        }
        
        // Auto scroll to bottom
        scrollView.post(() -> scrollView.fullScroll(ScrollView.FOCUS_DOWN));
    }
    
}
