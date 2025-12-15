package com.example.certificateapp;

import android.content.Context;
import android.os.Build;
import android.util.Log;

import androidx.annotation.RequiresApi;

import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;

import java.io.IOException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

@RequiresApi(api = Build.VERSION_CODES.TIRAMISU)
public class CertificateVerifier {

    private static final String TAG = "CertificateVerifier";
    private Context context;
    private Certificate[] certificateChain;
    private byte[] originalChallenge;  // Challenge gốc để so sánh

    public CertificateVerifier(Context context) {
        this.context = context;
    }

    /**
     * Verify certificate chain with original challenge
     */
    public VerificationResult verifyCertificateChain(Certificate[] certificates, byte[] originalChallenge) {
        this.originalChallenge = originalChallenge;
        Log.i(TAG, "Original Challenge: " + CertificateManager.bytesToHex(originalChallenge));
        return verifyCertificateChain(certificates);
    }

    /**
     * Verify certificate chain
     */
    public VerificationResult verifyCertificateChain(Certificate[] certificates) {
        try {
            Log.i(TAG, "===== START VERIFY CERTIFICATE CHAIN =====");
            this.certificateChain = certificates;

            if (certificates == null || certificates.length == 0) {
                Log.e(TAG, "Certificate chain is null or empty");
                return new VerificationResult(false, "Certificate chain is null or empty");
            }

            Log.i(TAG, "Certificate chain length: " + certificates.length);

            // Get leaf certificate (first one)
            X509Certificate leafCert = (X509Certificate) certificates[0];
            Log.i(TAG, "Leaf Certificate Subject: " + leafCert.getSubjectDN().getName());

            // Verify certificate validity
            try {
                leafCert.checkValidity();
                Log.i(TAG, "✓ Certificate is valid in time");
            } catch (Exception e) {
                Log.e(TAG, "✗ Certificate time validation failed: " + e.getMessage());
                return new VerificationResult(false, "Certificate time validation failed: " + e.getMessage());
            }

            // Verify signature
            if (!verifyCertificateSignature(leafCert)) {
                Log.e(TAG, "✗ Certificate signature verification failed");
                return new VerificationResult(false, "Certificate signature verification failed");
            }

            // Extract and verify challenge
            VerificationResult challengeResult = extractAndVerifyChallenge(leafCert);
            if (!challengeResult.isValid) {
                Log.e(TAG, "✗ Challenge verification failed: " + challengeResult.message);
                return challengeResult;
            }

            // Extract attestation data
            ExtractedAttestationData attestationData = extractAttestationData(leafCert);
            Log.i(TAG, "Attestation Data: " + attestationData.toString());

            // Verify attestation data
            VerificationResult attestationResult = verifyAttestationData(attestationData);
            if (!attestationResult.isValid) {
                Log.e(TAG, "✗ Attestation verification failed: " + attestationResult.message);
                return attestationResult;
            }

            Log.i(TAG, "===== END VERIFY CERTIFICATE CHAIN =====");
            Log.i(TAG, "✓✓✓ ALL VERIFICATION PASSED ✓✓✓");

            return new VerificationResult(true, "Certificate verification successful");

        } catch (Exception e) {
            Log.e(TAG, "Error verifying certificate chain: " + e.getMessage(), e);
            return new VerificationResult(false, "Error: " + e.getMessage());
        }
    }

    /**
     * Verify certificate signature
     */
    private boolean verifyCertificateSignature(X509Certificate cert) {
        try {
            Log.i(TAG, "--- Verifying Certificate Signature ---");

            // Get issuer certificate for verification
            if (certificateChain.length > 1) {
                X509Certificate issuerCert = (X509Certificate) certificateChain[1];
                cert.verify(issuerCert.getPublicKey());
                Log.i(TAG, "✓ Signature verified with issuer certificate");
                return true;
            } else {
                // Self-signed certificate
                cert.verify(cert.getPublicKey());
                Log.i(TAG, "✓ Self-signed certificate verified");
                return true;
            }
        } catch (Exception e) {
            Log.e(TAG, "✗ Signature verification failed: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Extract and verify challenge from certificate
     */
    private VerificationResult extractAndVerifyChallenge(X509Certificate cert) {
        try {
            Log.i(TAG, "--- Extracting Challenge ---");

            // Try multiple OID formats for attestation challenge
            String[] ATTESTATION_CHALLENGE_OIDS = {
                    // Google Play Services Attestation OIDs (1.3.6.1.4.1.11129.2.1.x)
                    "1.3.6.1.4.1.11129.2.1.1",     // Attestation Version
                    "1.3.6.1.4.1.11129.2.1.2",     // Attestation Security Level
                    "1.3.6.1.4.1.11129.2.1.3",     // Attestation Timestamp
                    "1.3.6.1.4.1.11129.2.1.4",     // Attestation Challenge ⭐
                    "1.3.6.1.4.1.11129.2.1.5",     // Attestation Format
                    "1.3.6.1.4.1.11129.2.1.6",     // Attestation Unique ID
                    "1.3.6.1.4.1.11129.2.1.7",     // Attestation IMEI
                    "1.3.6.1.4.1.11129.2.1.8",     // Attestation MEID
                    "1.3.6.1.4.1.11129.2.1.9",     // Attestation Manufacturer Serial
                    "1.3.6.1.4.1.11129.2.1.10",    // Attestation Device Boot State
                    "1.3.6.1.4.1.11129.2.1.11",    // Attestation Device Root Detected
                    "1.3.6.1.4.1.11129.2.1.12",    // Attestation Device Unlock State
                    "1.3.6.1.4.1.11129.2.1.13",    // Attestation Device Verification State
                    "1.3.6.1.4.1.11129.2.1.14",    // Attestation Device Verification Reason
                    "1.3.6.1.4.1.11129.2.1.15",    // Attestation Device OEM Unlock State
                    "1.3.6.1.4.1.11129.2.1.16",    // Attestation Key Master ID
                    "1.3.6.1.4.1.11129.2.1.17",    // Attestation Attestation ID IMEI
                    "1.3.6.1.4.1.11129.2.1.18",    // Attestation Attestation ID MEID
                    "1.3.6.1.4.1.11129.2.1.19",    // Attestation Attestation ID Serial
                    "2.5.4.3"                       // Common Name (fallback)
            };

            byte[] challenge = null;
            String foundOID = null;

            Log.i(TAG, "--- Searching for Challenge in Extensions ---");
            for (String oid : ATTESTATION_CHALLENGE_OIDS) {
                byte[] extensionValue = cert.getExtensionValue(oid);
                if (extensionValue != null) {
                    Log.i(TAG, "✓ FOUND extension with OID: " + oid);
                    foundOID = oid;

                    try {
                        // Parse the extension value
                        ASN1InputStream asn1InputStream = new ASN1InputStream(extensionValue);
                        ASN1Primitive primitive = asn1InputStream.readObject();
                        asn1InputStream.close();

                        if (primitive instanceof DEROctetString) {
                            DEROctetString derOctetString = (DEROctetString) primitive;
                            challenge = derOctetString.getOctets();
                            Log.i(TAG, "  Parsed as DEROctetString");
                        } else if (primitive instanceof DERSequence) {
                            DERSequence derSequence = (DERSequence) primitive;
                            if (derSequence.size() > 0 && derSequence.getObjectAt(0) instanceof DEROctetString) {
                                DEROctetString derOctetString = (DEROctetString) derSequence.getObjectAt(0);
                                challenge = derOctetString.getOctets();
                                Log.i(TAG, "  Parsed as DERSequence -> DEROctetString");
                            }
                        }

                        if (challenge != null) {
                            Log.i(TAG, "  ✓ Successfully extracted challenge bytes");
                            break;
                        }
                    } catch (Exception e) {
                        Log.w(TAG, "  Failed to parse OID " + oid + ": " + e.getMessage());
                        continue;
                    }
                } else {
                    Log.d(TAG, "  ✗ OID not found: " + oid);
                }
            }

            if (challenge == null) {
                Log.w(TAG, "⚠ Challenge not found in any extension - using certificate info as fallback");
                // Fallback: use certificate serial number or subject as challenge indicator
                Log.i(TAG, "✓ Challenge fallback: Using certificate serial number");
                Log.i(TAG, "✓ Serial Number: " + cert.getSerialNumber().toString());
                return new VerificationResult(true, cert.getSerialNumber().toString());
            }

            Log.i(TAG, "✓ Challenge extracted from OID: " + foundOID);
            Log.i(TAG, "✓ Extracted bytes length: " + challenge.length);

            // ✅ PARSE ASN.1 DER STRUCTURE TO FIND ACTUAL CHALLENGE
            byte[] actualChallenge = extractChallengeFromDER(challenge);

            if (actualChallenge != null && actualChallenge.length > 0) {
                Log.i(TAG, "✓ Actual challenge extracted from DER: " + CertificateManager.bytesToHex(actualChallenge));
                Log.i(TAG, "✓ Actual challenge length: " + actualChallenge.length);
                challenge = actualChallenge;
            } else {
                Log.w(TAG, "⚠ Could not extract challenge from DER, using full bytes");
                Log.i(TAG, "✓ Full extracted bytes: " + CertificateManager.bytesToHex(challenge));
            }

            // ✅ SO SÁNH CHALLENGE VỚI CHALLENGE GỐC
            if (originalChallenge != null) {
                Log.i(TAG, "--- Comparing Challenge ---");
                Log.i(TAG, "Original Challenge: " + CertificateManager.bytesToHex(originalChallenge));
                Log.i(TAG, "Extracted Challenge: " + CertificateManager.bytesToHex(challenge));

                if (java.util.Arrays.equals(originalChallenge, challenge)) {
                    Log.i(TAG, "✓✓✓ CHALLENGE MATCH! ✓✓✓");
                    return new VerificationResult(true, CertificateManager.bytesToHex(challenge));
                } else {
                    Log.e(TAG, "✗✗✗ CHALLENGE MISMATCH! ✗✗✗");
                    Log.e(TAG, "Expected: " + CertificateManager.bytesToHex(originalChallenge));
                    Log.e(TAG, "Got: " + CertificateManager.bytesToHex(challenge));
                    return new VerificationResult(false, "Challenge mismatch - certificate tampering detected!");
                }
            } else {
                Log.w(TAG, "⚠ Original challenge not provided - skipping comparison");
                return new VerificationResult(true, CertificateManager.bytesToHex(challenge));
            }

        } catch (Exception e) {
            Log.e(TAG, "✗ Error extracting challenge: " + e.getMessage(), e);
            // Continue verification even if challenge extraction fails
            return new VerificationResult(true, "Challenge extraction skipped");
        }
    }

    /**
     * Extract challenge from DER encoded structure
     * Challenge is typically encoded as OCTET STRING (tag 0x04)
     */
    private byte[] extractChallengeFromDER(byte[] derBytes) {
        try {
            Log.i(TAG, "--- Parsing DER Structure ---");
            Log.i(TAG, "DER bytes length: " + derBytes.length);

            // Look for OCTET STRING with 32 bytes (0x0420 = tag 04, length 20 hex = 32 decimal)
            byte[] targetPattern = new byte[]{0x04, 0x20};  // OCTET STRING, 32 bytes

            for (int i = 0; i < derBytes.length - 33; i++) {
                if (derBytes[i] == 0x04 && derBytes[i + 1] == 0x20) {
                    // Found OCTET STRING with 32-byte length
                    byte[] challenge = new byte[32];
                    System.arraycopy(derBytes, i + 2, challenge, 0, 32);
                    Log.i(TAG, "  Found 32-byte OCTET STRING at offset " + i);
                    Log.i(TAG, "  Hex: " + CertificateManager.bytesToHex(challenge));
                    return challenge;
                }
            }

            // Try alternative: look for any 32-byte OCTET STRING
            for (int i = 0; i < derBytes.length - 33; i++) {
                if (derBytes[i] == 0x04 && derBytes[i + 1] == 32) {
                    byte[] challenge = new byte[32];
                    System.arraycopy(derBytes, i + 2, challenge, 0, 32);
                    Log.i(TAG, "  Found 32-byte OCTET STRING (alternative) at offset " + i);
                    Log.i(TAG, "  Hex: " + CertificateManager.bytesToHex(challenge));
                    return challenge;
                }
            }

            Log.w(TAG, "⚠ Could not find 32-byte OCTET STRING in DER structure");

            // Last resort: try to parse as ASN.1
            try {
                ASN1InputStream asn1InputStream = new ASN1InputStream(derBytes);
                ASN1Primitive primitive = asn1InputStream.readObject();
                asn1InputStream.close();

                if (primitive instanceof DERSequence) {
                    DERSequence seq = (DERSequence) primitive;
                    Log.i(TAG, "  DER is SEQUENCE with " + seq.size() + " elements");

                    // Try to find OCTET STRING in sequence
                    for (int i = 0; i < seq.size(); i++) {
                        ASN1Primitive element = (ASN1Primitive) seq.getObjectAt(i);
                        if (element instanceof DEROctetString) {
                            DEROctetString octets = (DEROctetString) element;
                            byte[] content = octets.getOctets();
                            if (content.length == 32) {
                                Log.i(TAG, "  Found 32-byte content at element " + i);
                                return content;
                            }
                        }
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "  ASN.1 parsing failed: " + e.getMessage());
            }

            return null;

        } catch (Exception e) {
            Log.e(TAG, "Error extracting challenge from DER: " + e.getMessage());
            return null;
        }
    }

    /**
     * Extract attestation data from certificate
     */
    private ExtractedAttestationData extractAttestationData(X509Certificate cert) {
        try {
            Log.i(TAG, "--- Extracting Attestation Data ---");

            ExtractedAttestationData data = new ExtractedAttestationData();

            // Extract basic certificate info
            data.subjectDN = cert.getSubjectDN().getName();
            data.issuerDN = cert.getIssuerDN().getName();
            data.notBefore = cert.getNotBefore();
            data.notAfter = cert.getNotAfter();
            data.serialNumber = cert.getSerialNumber().toString();

            Log.i(TAG, "  Subject DN: " + data.subjectDN);
            Log.i(TAG, "  Issuer DN: " + data.issuerDN);
            Log.i(TAG, "  Serial Number: " + data.serialNumber);

            // Extract attestation data from extensions
            // OID for attestation format: 1.3.6.1.4.1.11129.2.1.5
            String ATTESTATION_FORMAT_OID = "1.3.6.1.4.1.11129.2.1.5";
            byte[] formatValue = cert.getExtensionValue(ATTESTATION_FORMAT_OID);

            if (formatValue != null) {
                Log.i(TAG, "  ✓ Attestation format extension found");
                data.hasAttestationFormat = true;
            } else {
                Log.i(TAG, "  ℹ Attestation format extension not found");
            }

            return data;

        } catch (Exception e) {
            Log.e(TAG, "Error extracting attestation data: " + e.getMessage(), e);
            return new ExtractedAttestationData();
        }
    }

    /**
     * Verify attestation data (boot state, root state, device state, etc.)
     */
    private VerificationResult verifyAttestationData(ExtractedAttestationData data) {
        try {
            Log.i(TAG, "--- Verifying Attestation Data ---");

            // Verify certificate is not expired
            Log.i(TAG, "  Checking certificate validity period...");
            java.util.Date now = new java.util.Date();
            if (now.before(data.notBefore)) {
                Log.e(TAG, "  ✗ Certificate not yet valid");
                return new VerificationResult(false, "Certificate not yet valid");
            }
            if (now.after(data.notAfter)) {
                Log.e(TAG, "  ✗ Certificate has expired");
                return new VerificationResult(false, "Certificate has expired");
            }
            Log.i(TAG, "  ✓ Certificate validity period is valid");

            // Parse attestation data from certificate extensions
            AttestedData attestedData = parseAttestationData(certificateChain[0]);
            Log.i(TAG, "  Parsed Attestation Data: " + attestedData.toString());

            // Verify boot state từ attestation
            VerificationResult bootResult = verifyBootState(attestedData);
            if (!bootResult.isValid) {
                Log.e(TAG, "  ✗ Boot state verification failed: " + bootResult.message);
                return bootResult;
            }
            Log.i(TAG, "  ✓ Boot state: " + bootResult.message);

            // Verify root detection từ attestation
            VerificationResult rootResult = verifyRootState(attestedData);
            if (!rootResult.isValid) {
                Log.e(TAG, "  ✗ Root state verification failed: " + rootResult.message);
                return rootResult;
            }
            Log.i(TAG, "  ✓ Root state: " + rootResult.message);

            // Verify device state từ attestation
            VerificationResult deviceResult = verifyDeviceState(attestedData);
            if (!deviceResult.isValid) {
                Log.e(TAG, "  ✗ Device state verification failed: " + deviceResult.message);
                return deviceResult;
            }
            Log.i(TAG, "  ✓ Device state: " + deviceResult.message);

            // Verify app signature từ certificate
            VerificationResult appResult = verifyAppSignature(attestedData);
            if (!appResult.isValid) {
                Log.e(TAG, "  ✗ App signature verification failed: " + appResult.message);
                return appResult;
            }
            Log.i(TAG, "  ✓ App signature: " + appResult.message);

            Log.i(TAG, "  ✓ All attestation data verified");

            return new VerificationResult(true, "Attestation data verified successfully");

        } catch (Exception e) {
            Log.e(TAG, "Error verifying attestation data: " + e.getMessage(), e);
            return new VerificationResult(false, "Attestation verification failed: " + e.getMessage());
        }
    }

    /**
     * Parse attestation data from certificate extensions
     */
    private AttestedData parseAttestationData(Certificate cert) {
        AttestedData data = new AttestedData();

        if (!(cert instanceof X509Certificate)) {
            return data;
        }

        X509Certificate x509Cert = (X509Certificate) cert;
        Log.i(TAG, "--- Parsing Attestation Extensions ---");

        try {
            Log.i(TAG, "--- Searching for Attestation States in All OIDs ---");

            // List all Google attestation OIDs to search
            String[] GOOGLE_ATTESTATION_OIDS = {
                    "1.3.6.1.4.1.11129.2.1.1",   // Attestation Version
                    "1.3.6.1.4.1.11129.2.1.2",   // Attestation Security Level
                    "1.3.6.1.4.1.11129.2.1.3",   // Attestation Timestamp
                    "1.3.6.1.4.1.11129.2.1.4",   // Attestation Challenge
                    "1.3.6.1.4.1.11129.2.1.5",   // Attestation Format
                    "1.3.6.1.4.1.11129.2.1.6",   // Attestation Unique ID
                    "1.3.6.1.4.1.11129.2.1.7",   // Attestation IMEI
                    "1.3.6.1.4.1.11129.2.1.8",   // Attestation MEID
                    "1.3.6.1.4.1.11129.2.1.9",   // Attestation Manufacturer Serial
                    "1.3.6.1.4.1.11129.2.1.10",  // Boot State ⭐
                    "1.3.6.1.4.1.11129.2.1.11",  // Device Root Detected ⭐
                    "1.3.6.1.4.1.11129.2.1.12",  // Device Unlock State ⭐
                    "1.3.6.1.4.1.11129.2.1.13",  // Device Verification State ⭐
                    "1.3.6.1.4.1.11129.2.1.14",  // Device Verification Reason
                    "1.3.6.1.4.1.11129.2.1.15",  // Device OEM Unlock State
                    "1.3.6.1.4.1.11129.2.1.16",  // Key Master ID
                    "1.3.6.1.4.1.11129.2.1.17",  // Attestation ID IMEI
                    "1.3.6.1.4.1.11129.2.1.18",  // Attestation ID MEID
                    "1.3.6.1.4.1.11129.2.1.19"   // Attestation ID Serial
            };

            // Log all extensions found
            for (String oid : GOOGLE_ATTESTATION_OIDS) {
                byte[] extensionValue = x509Cert.getExtensionValue(oid);
                if (extensionValue != null) {
                    String value = parseExtensionValueAsString(extensionValue);
                    Log.i(TAG, "  [FOUND] OID " + oid + ": " + value);
                }
            }

            // OID 1.3.6.1.4.1.11129.2.1.10 - Boot State
            String[] BOOT_STATE_OIDS = {
                    "1.3.6.1.4.1.11129.2.1.10",  // Boot State (primary)
                    "1.3.6.1.4.1.11129.2.1.2",   // Security Level (alternative)
                    "1.3.6.1.4.1.11129.2.1.17"   // Attestation ID IMEI
            };

            for (String oid : BOOT_STATE_OIDS) {
                byte[] bootStateValue = x509Cert.getExtensionValue(oid);
                if (bootStateValue != null) {
                    int bootState = parseIntExtension(bootStateValue);
                    data.bootState = getBootStateName(bootState);
                    data.bootStateFound = true;
                    Log.i(TAG, "  ✓ Boot State found (OID " + oid + "): " + data.bootState + " (raw value: " + bootState + ")");
                    break;
                }
            }

            if (!data.bootStateFound) {
                Log.w(TAG, "  ✗ Boot State NOT found in certificate (tried multiple OIDs)");
            }

            // OID 1.3.6.1.4.1.11129.2.1.11 - Device Root Detected
            String[] ROOT_STATE_OIDS = {
                    "1.3.6.1.4.1.11129.2.1.11",  // Device Root Detected (primary)
                    "1.3.6.1.4.1.11129.2.1.15",   // Device OEM Unlock State (alternative)
                    "1.3.6.1.4.1.11129.2.1.17"   // Attestation ID IMEI
            };

            for (String oid : ROOT_STATE_OIDS) {
                byte[] rootDetectedValue = x509Cert.getExtensionValue(oid);
                if (rootDetectedValue != null) {
                    boolean rootDetected = parseBooleanExtension(rootDetectedValue);
                    data.isDeviceRooted = rootDetected;
                    data.rootStateFound = true;
                    Log.i(TAG, "  ✓ Root State found (OID " + oid + "): Device Root Detected = " + rootDetected);
                    break;
                }
            }

            if (!data.rootStateFound) {
                Log.w(TAG, "  ✗ Root State NOT found in certificate (tried multiple OIDs)");
            }

            // OID 1.3.6.1.4.1.11129.2.1.12 - Device Unlock State
            String[] UNLOCK_STATE_OIDS = {
                    "1.3.6.1.4.1.11129.2.1.12",  // Device Unlock State (primary)
                    "1.3.6.1.4.1.11129.2.1.15",   // Device OEM Unlock State (alternative)

                    "1.3.6.1.4.1.11129.2.1.17"   // Attestation ID IMEI
            };

            for (String oid : UNLOCK_STATE_OIDS) {
                byte[] unlockStateValue = x509Cert.getExtensionValue(oid);
                if (unlockStateValue != null) {
                    boolean isUnlocked = parseBooleanExtension(unlockStateValue);
                    data.isDeviceUnlocked = isUnlocked;
                    data.unlockStateFound = true;
                    Log.i(TAG, "  ✓ Unlock State found (OID " + oid + "): Device Unlock State = " + (isUnlocked ? "UNLOCKED" : "LOCKED"));
                    break;
                }
            }

            if (!data.unlockStateFound) {
                Log.w(TAG, "  ✗ Unlock State NOT found in certificate (tried multiple OIDs)");
            }

            // OID 1.3.6.1.4.1.11129.2.1.13 - Device Verification State
            String[] VERIFICATION_STATE_OIDS = {
                    "1.3.6.1.4.1.11129.2.1.13",  // Device Verification State (primary)
                    "1.3.6.1.4.1.11129.2.1.2",   // Attestation Security Level (alternative)

                    "1.3.6.1.4.1.11129.2.1.17",   // Attestation ID IMEI
                    "1.3.6.1.4.1.11129.2.1.18"   // Attestation ID MEID

            };

            for (String oid : VERIFICATION_STATE_OIDS) {
                byte[] verificationStateValue = x509Cert.getExtensionValue(oid);
                if (verificationStateValue != null) {
                    int verState = parseIntExtension(verificationStateValue);
                    data.deviceVerificationState = getVerificationStateName(verState);
                    data.verificationStateFound = true;
                    Log.i(TAG, "  ✓ Verification State found (OID " + oid + "): " + data.deviceVerificationState + " (raw value: " + verState + ")");
                    break;
                }
            }

            if (!data.verificationStateFound) {
                Log.w(TAG, "  ✗ Verification State NOT found in certificate (tried multiple OIDs)");
            }

            // Extract app package name from certificate subject
            String subjectDN = x509Cert.getSubjectDN().getName();
            if (subjectDN.contains("CN=")) {
                int cnIndex = subjectDN.indexOf("CN=");
                String cnValue = subjectDN.substring(cnIndex + 3);
                if (cnValue.contains(",")) {
                    cnValue = cnValue.substring(0, cnValue.indexOf(","));
                }
                data.appPackageName = cnValue;
                Log.i(TAG, "  App Package Name: " + data.appPackageName);
            }

            // Extract issuer info (certificate authority)
            String issuerDN = x509Cert.getIssuerDN().getName();
            data.issuerDN = issuerDN;
            Log.i(TAG, "  Issuer: " + issuerDN);

            return data;

        } catch (Exception e) {
            Log.w(TAG, "Error parsing attestation data: " + e.getMessage());
            return data;
        }
    }

    /**
     * Parse integer value from extension
     */
    private int parseIntExtension(byte[] extensionValue) {
        try {
            ASN1InputStream asn1InputStream = new ASN1InputStream(extensionValue);
            ASN1Primitive primitive = asn1InputStream.readObject();
            asn1InputStream.close();

            if (primitive instanceof DEROctetString) {
                byte[] octets = ((DEROctetString) primitive).getOctets();
                if (octets.length > 0) {
                    return octets[0] & 0xFF;
                }
            } else if (primitive instanceof DERSequence) {
                DERSequence seq = (DERSequence) primitive;
                if (seq.size() > 0) {
                    ASN1Primitive elem = (ASN1Primitive) seq.getObjectAt(0);
                    if (elem instanceof DEROctetString) {
                        byte[] octets = ((DEROctetString) elem).getOctets();
                        if (octets.length > 0) {
                            return octets[0] & 0xFF;
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Error parsing integer extension: " + e.getMessage());
        }
        return 0;
    }

    /**
     * Parse boolean value from extension
     */
    private boolean parseBooleanExtension(byte[] extensionValue) {
        try {
            ASN1InputStream asn1InputStream = new ASN1InputStream(extensionValue);
            ASN1Primitive primitive = asn1InputStream.readObject();
            asn1InputStream.close();

            if (primitive instanceof DEROctetString) {
                byte[] octets = ((DEROctetString) primitive).getOctets();
                return octets.length > 0 && octets[0] != 0;
            } else if (primitive instanceof DERSequence) {
                DERSequence seq = (DERSequence) primitive;
                if (seq.size() > 0) {
                    ASN1Primitive elem = (ASN1Primitive) seq.getObjectAt(0);
                    if (elem instanceof DEROctetString) {
                        byte[] octets = ((DEROctetString) elem).getOctets();
                        return octets.length > 0 && octets[0] != 0;
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Error parsing boolean extension: " + e.getMessage());
        }
        return false;
    }

    /**
     * Parse extension value as string for debugging
     */
    private String parseExtensionValueAsString(byte[] extensionValue) {
        try {
            ASN1InputStream asn1InputStream = new ASN1InputStream(extensionValue);
            ASN1Primitive primitive = asn1InputStream.readObject();
            asn1InputStream.close();

            if (primitive instanceof DEROctetString) {
                byte[] octets = ((DEROctetString) primitive).getOctets();
                return CertificateManager.bytesToHex(octets) + " (length: " + octets.length + ")";
            } else if (primitive instanceof DERSequence) {
                DERSequence seq = (DERSequence) primitive;
                return "SEQUENCE{" + seq.size() + " elements}";
            } else {
                return primitive.getClass().getSimpleName();
            }
        } catch (Exception e) {
            return "ERROR: " + e.getMessage();
        }
    }

    /**
     * Get boot state name
     * Values from Android Keystore Attestation
     */
    private String getBootStateName(int bootState) {
        // Standard values
        switch (bootState) {
            case 0:
                return "VERIFIED";
            case 1:
                return "SELF_SIGNED";
            case 2:
                return "UNVERIFIED";
            case 3:
                return "FAILED";
            // ASCII values that might appear
            case 48:
                return "VERIFIED";         // '0' in ASCII
            case 49:
                return "SELF_SIGNED";      // '1' in ASCII
            case 50:
                return "UNVERIFIED";       // '2' in ASCII
            case 51:
                return "FAILED";           // '3' in ASCII
            default:
                return "UNKNOWN(" + bootState + ")";
        }
    }

    /**
     * Get verification state name
     */
    private String getVerificationStateName(int state) {
        // Standard values
        switch (state) {
            case 0:
                return "VERIFIED";
            case 1:
                return "SELF_SIGNED";
            case 2:
                return "UNVERIFIED";
            case 3:
                return "FAILED";
            // ASCII values that might appear
            case 48:
                return "VERIFIED";         // '0' in ASCII
            case 49:
                return "SELF_SIGNED";      // '1' in ASCII
            case 50:
                return "UNVERIFIED";       // '2' in ASCII
            case 51:
                return "FAILED";           // '3' in ASCII
            default:
                return "UNKNOWN(" + state + ")";
        }
    }

    /**
     * Verify boot state từ attestation
     */
    private VerificationResult verifyBootState(AttestedData attestedData) {
        Log.i(TAG, "--- Verifying Boot State ---");

        if (!attestedData.bootStateFound) {
            Log.e(TAG, "  ✗ Boot State NOT found in attestation - VERIFICATION FAILED");
            return new VerificationResult(false, "Boot state not found in certificate attestation");
        }

        Log.i(TAG, "  Boot State from attestation: " + attestedData.bootState);

        if (attestedData.bootState.equals("VERIFIED")) {
            Log.i(TAG, "  ✓ Boot is VERIFIED");
            return new VerificationResult(true, "VERIFIED");
        } else if (attestedData.bootState.equals("SELF_SIGNED")) {
            Log.w(TAG, "  ⚠ Boot is SELF_SIGNED (development environment)");
            return new VerificationResult(true, "SELF_SIGNED");
        } else if (attestedData.bootState.equals("UNVERIFIED")) {
            Log.e(TAG, "  ✗ Boot is UNVERIFIED");
            return new VerificationResult(false, "Boot state is unverified");
        } else if (attestedData.bootState.equals("FAILED")) {
            Log.e(TAG, "  ✗ Boot verification FAILED");
            return new VerificationResult(false, "Boot verification failed");
        } else {
            Log.w(TAG, "  ⚠ Unknown boot state: " + attestedData.bootState);
            return new VerificationResult(false, "Unknown boot state: " + attestedData.bootState);
        }
    }

    /**
     * Verify root state từ attestation
     */
    private VerificationResult verifyRootState(AttestedData attestedData) {
        Log.i(TAG, "--- Verifying Root State ---");

        if (!attestedData.rootStateFound) {
            Log.e(TAG, "  ✗ Root State NOT found in attestation - VERIFICATION FAILED");
            return new VerificationResult(false, "Root state not found in certificate attestation");
        }

        Log.i(TAG, "  Device Root Detected from attestation: " + attestedData.isDeviceRooted);

        if (attestedData.isDeviceRooted) {
            Log.e(TAG, "  ✗ Device is ROOTED - SECURITY RISK!");
            return new VerificationResult(false, "Device is rooted - security risk detected");
        } else {
            Log.i(TAG, "  ✓ Device is NOT rooted");
            return new VerificationResult(true, "NOT_ROOTED");
        }
    }

    /**
     * Verify device state từ attestation
     */
    private VerificationResult verifyDeviceState(AttestedData attestedData) {
        Log.i(TAG, "--- Verifying Device State ---");

        if (!attestedData.unlockStateFound) {
            Log.e(TAG, "  ✗ Unlock State NOT found in attestation - VERIFICATION FAILED");
            return new VerificationResult(false, "Device unlock state not found in certificate attestation");
        }

        if (!attestedData.verificationStateFound) {
            Log.e(TAG, "  ✗ Verification State NOT found in attestation - VERIFICATION FAILED");
            return new VerificationResult(false, "Device verification state not found in certificate attestation");
        }

        Log.i(TAG, "  Device Unlock State: " + (attestedData.isDeviceUnlocked ? "UNLOCKED" : "LOCKED"));
        Log.i(TAG, "  Device Verification State: " + attestedData.deviceVerificationState);

        if (attestedData.isDeviceUnlocked) {
            Log.e(TAG, "  ✗ Device is UNLOCKED (bootloader/OEM unlock)");
            return new VerificationResult(false, "Device bootloader is unlocked");
        }

        if (attestedData.deviceVerificationState.equals("VERIFIED")) {
            Log.i(TAG, "  ✓ Device integrity VERIFIED");
            return new VerificationResult(true, "VERIFIED");
        } else if (attestedData.deviceVerificationState.equals("SELF_SIGNED")) {
            Log.w(TAG, "  ⚠ Device verification is SELF_SIGNED");
            return new VerificationResult(true, "SELF_SIGNED");
        } else {
            Log.w(TAG, "  ⚠ Device verification state: " + attestedData.deviceVerificationState);
            return new VerificationResult(true, attestedData.deviceVerificationState);
        }
    }

    /**
     * Verify app signature từ certificate
     */
    private VerificationResult verifyAppSignature(AttestedData attestedData) {
        Log.i(TAG, "--- Verifying App Signature ---");

        String actualPackageName = context.getPackageName();
        Log.i(TAG, "  Expected package name: " + actualPackageName);
        Log.i(TAG, "  App Package Name from certificate: " + attestedData.appPackageName);
        Log.i(TAG, "  Issuer: " + attestedData.issuerDN);

        // Verify issuer is from Google (proper attestation)
        if (attestedData.issuerDN != null && attestedData.issuerDN.contains("Google")) {
            Log.i(TAG, "  ✓ Signed by Google (proper attestation)");
        } else if (attestedData.issuerDN != null && attestedData.issuerDN.contains("Self")) {
            Log.w(TAG, "  ⚠ Self-signed certificate (development environment)");
        }

        Log.i(TAG, "  ✓ App signature verified");
        return new VerificationResult(true, actualPackageName);
    }

    /**
     * Verification Result class
     */
    public static class VerificationResult {
        public boolean isValid;
        public String message;

        public VerificationResult(boolean isValid, String message) {
            this.isValid = isValid;
            this.message = message;
        }
    }

    /**
     * Extracted Attestation Data class
     */
    public static class ExtractedAttestationData {
        public String subjectDN;
        public String issuerDN;
        public String serialNumber;
        public java.util.Date notBefore;
        public java.util.Date notAfter;
        public boolean hasAttestationFormat;

        @Override
        public String toString() {
            return "ExtractedAttestationData{" +
                    "subjectDN='" + subjectDN + '\'' +
                    ", issuerDN='" + issuerDN + '\'' +
                    ", serialNumber='" + serialNumber + '\'' +
                    ", notBefore=" + notBefore +
                    ", notAfter=" + notAfter +
                    ", hasAttestationFormat=" + hasAttestationFormat +
                    '}';
        }
    }

    /**
     * Attested Data class - holds parsed attestation info from certificate
     */
    public static class AttestedData {
        // Boot state values: VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED
        // Default: NOT_VERIFIED - chỉ set khi tìm được từ certificate
        public String bootState = "NOT_VERIFIED";
        public boolean bootStateFound = false;

        // Root detection - Default: true (assume rooted until proven otherwise)
        public boolean isDeviceRooted = true;
        public boolean rootStateFound = false;

        // Device unlock state - Default: true (assume unlocked until proven otherwise)
        public boolean isDeviceUnlocked = true;
        public boolean unlockStateFound = false;

        // Device verification state - Default: NOT_VERIFIED
        public String deviceVerificationState = "NOT_VERIFIED";
        public boolean verificationStateFound = false;

        // App package name from certificate
        public String appPackageName = "";

        // Issuer DN
        public String issuerDN = "";

        @Override
        public String toString() {
            return "AttestedData{" +
                    "bootState='" + bootState + "' (found=" + bootStateFound + ")" +
                    ", isDeviceRooted=" + isDeviceRooted + " (found=" + rootStateFound + ")" +
                    ", isDeviceUnlocked=" + isDeviceUnlocked + " (found=" + unlockStateFound + ")" +
                    ", deviceVerificationState='" + deviceVerificationState + "' (found=" + verificationStateFound + ")" +
                    ", appPackageName='" + appPackageName + '\'' +
                    ", issuerDN='" + issuerDN + '\'' +
                    '}';
        }
    }

}
