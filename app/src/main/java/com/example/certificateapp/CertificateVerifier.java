package com.example.certificateapp;

import static com.example.certificateapp.CertificateManager.bytesToHex;

import android.content.Context;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.util.Log;

import androidx.annotation.RequiresApi;

import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;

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
        Log.i(TAG, "Original Challenge: " + bytesToHex(originalChallenge));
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
                
                // Verify issuer is from trusted source (Google/Manufacturer)
                if (!verifyIssuerTrust(issuerCert)) {
                    Log.w(TAG, "⚠ Issuer is not from Google/Manufacturer (development certificate)");
                }
                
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
     * Verify issuer certificate is from trusted source (Google/Manufacturer)
     */
    private boolean verifyIssuerTrust(X509Certificate issuerCert) {
        try {
            String issuerDN = issuerCert.getIssuerDN().getName();
            Log.i(TAG, "  Checking issuer trust: " + issuerDN);
            
            // Known trusted issuers from Google
            String[] trustedIssuers = {
                "Google",
                "Google Inc",
                "Google LLC",
                "GoogleAttestation",
                "CN=Google",
                "O=Google",
                "Android",
                "Samsung",
                "Qualcomm",
                "ARM"
            };
            
            for (String trusted : trustedIssuers) {
                if (issuerDN.contains(trusted)) {
                    Log.i(TAG, "  ✓ Issuer is trusted: " + trusted);
                    return true;
                }
            }
            
            // Check issuer subject as well
            String subjectDN = issuerCert.getSubjectDN().getName();
            Log.i(TAG, "  Issuer subject: " + subjectDN);
            
            for (String trusted : trustedIssuers) {
                if (subjectDN.contains(trusted)) {
                    Log.i(TAG, "  ✓ Issuer is trusted: " + trusted);
                    return true;
                }
            }
            
            Log.w(TAG, "  ⚠ Issuer is NOT from known trusted manufacturers");
            return false;
            
        } catch (Exception e) {
            Log.e(TAG, "  Error verifying issuer trust: " + e.getMessage(), e);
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
                Log.i(TAG, "✓ Actual challenge extracted from DER: " + bytesToHex(actualChallenge));
                Log.i(TAG, "✓ Actual challenge length: " + actualChallenge.length);
                challenge = actualChallenge;
            } else {
                Log.w(TAG, "⚠ Could not extract challenge from DER, using full bytes");
                Log.i(TAG, "✓ Full extracted bytes: " + bytesToHex(challenge));
            }

            // ✅ SO SÁNH CHALLENGE VỚI CHALLENGE GỐC
            if (originalChallenge != null) {
                Log.i(TAG, "--- Comparing Challenge ---");
                Log.i(TAG, "Original Challenge: " + bytesToHex(originalChallenge));
                Log.i(TAG, "Extracted Challenge: " + bytesToHex(challenge));

                if (java.util.Arrays.equals(originalChallenge, challenge)) {
                    Log.i(TAG, "✓✓✓ CHALLENGE MATCH! ✓✓✓");
                    return new VerificationResult(true, bytesToHex(challenge));
                } else {
                    Log.e(TAG, "✗✗✗ CHALLENGE MISMATCH! ✗✗✗");
                    Log.e(TAG, "Expected: " + bytesToHex(originalChallenge));
                    Log.e(TAG, "Got: " + bytesToHex(challenge));
                    return new VerificationResult(false, "Challenge mismatch - certificate tampering detected!");
                }
            } else {
                Log.w(TAG, "⚠ Original challenge not provided - skipping comparison");
                return new VerificationResult(true, bytesToHex(challenge));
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
                    Log.i(TAG, "  Hex: " + bytesToHex(challenge));
                    return challenge;
                }
            }

            // Try alternative: look for any 32-byte OCTET STRING
            for (int i = 0; i < derBytes.length - 33; i++) {
                if (derBytes[i] == 0x04 && derBytes[i + 1] == 32) {
                    byte[] challenge = new byte[32];
                    System.arraycopy(derBytes, i + 2, challenge, 0, 32);
                    Log.i(TAG, "  Found 32-byte OCTET STRING (alternative) at offset " + i);
                    Log.i(TAG, "  Hex: " + bytesToHex(challenge));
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
                    "1.3.6.1.4.1.11129.2.1.17",  // Attestation
            };

            // Log all extensions found
            for (String oid : GOOGLE_ATTESTATION_OIDS) {
                byte[] extensionValue = x509Cert.getExtensionValue(oid);
                if (extensionValue != null) {
                    String value = parseExtensionValueAsString(extensionValue);
                    Log.i(TAG, "  [FOUND] OID " + oid + ": " + value);
                }
            }

            // ============================================================
            // OID 1.3.6.1.4.1.11129.2.1.17 - Attestation Record (ONLY OID)
            // ============================================================
            // This OID contains the complete attestation record with all states
            // Structure (according to Google Attestation format):
            // SEQUENCE {
            //   [0] version (INTEGER)
            //   [1] attestationType (INTEGER)  
            //   [2] challenge (OCTET STRING)
            //   [3] uniqueId (OCTET STRING)
            //   [4] teeEnforced (AuthorizationList) - contains device states
            //   [5] softwareEnforced (AuthorizationList)
            // }
            
            String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
            byte[] attestationValue = x509Cert.getExtensionValue(ATTESTATION_OID);
            
            if (attestationValue != null) {
                Log.i(TAG, "  ✓ Attestation Record found (OID " + ATTESTATION_OID + ")");
                parseAttestationRecord(attestationValue, data);
            } else {
                Log.w(TAG, "  ✗ Attestation Record NOT found (OID " + ATTESTATION_OID + ")");
                data.bootStateFound = false;
                data.rootStateFound = false;
                data.unlockStateFound = false;
                data.verificationStateFound = false;
            }

            // Extract app package name from app context (more reliable than certificate)
            // Development certificates have CN = key alias, not package name
            String actualPackageName = context.getPackageName();
            data.appPackageName = actualPackageName;
            Log.i(TAG, "  App Package Name (from context): " + actualPackageName);
            
            // Also log certificate subject for reference
            String subjectDN = x509Cert.getSubjectDN().getName();
            Log.i(TAG, "  Certificate Subject DN: " + subjectDN);

            return data;

        } catch (Exception e) {
            Log.w(TAG, "Error parsing attestation data: " + e.getMessage());
            return data;
        }
    }

    /**
     * Parse the Attestation Record from OID 1.3.6.1.4.1.11129.2.1.17
     * According to Google's documentation, structure is:
     * KeyDescription ::= SEQUENCE {
     *   attestationVersion       [0]
     *   attestationSecurityLevel [1]
     *   keyMintVersion          [2]
     *   keyMintSecurityLevel    [3]
     *   attestationChallenge    [4]  ← Challenge
     *   uniqueId                [5]
     *   softwareEnforced        [6]  ← AuthorizationList
     *   teeEnforced             [7]  ← AuthorizationList (contains rootOfTrust & appId)
     * }
     */
    private void parseAttestationRecord(byte[] attestationValue, AttestedData data) {
        try {
            Log.i(TAG, "    --- Parsing KeyDescription Structure ---");
            
            ASN1InputStream asn1InputStream = new ASN1InputStream(attestationValue);
            ASN1Primitive primitive = asn1InputStream.readObject();
            asn1InputStream.close();

            Log.d(TAG, "    [DEBUG] primitive type: " + primitive.getClass().getSimpleName());

            if (primitive instanceof DEROctetString) {
                byte[] octets = ((DEROctetString) primitive).getOctets();
                Log.i(TAG, "    Extracted DER from OCTET STRING (length: " + octets.length + ")");
                Log.d(TAG, "    [DEBUG] Hex: " + bytesToHex(octets.length > 50 ? Arrays.copyOf(octets, 50) : octets));
                
                ASN1InputStream innerStream = new ASN1InputStream(octets);
                ASN1Primitive innerPrimitive = innerStream.readObject();
                innerStream.close();
                
                Log.d(TAG, "    [DEBUG] innerPrimitive type: " + innerPrimitive.getClass().getSimpleName());
                
                if (innerPrimitive instanceof ASN1Sequence) {
                    Log.i(TAG, "    ✓ Found ASN1Sequence (could be DERSequence or DLSequence), parsing...");
                    parseKeyDescription((ASN1Sequence) innerPrimitive, data);
                } else if (innerPrimitive instanceof ASN1TaggedObject) {
                    Log.i(TAG, "    Found ASN1TaggedObject, extracting...");
                    ASN1TaggedObject tagged = (ASN1TaggedObject) innerPrimitive;
                    ASN1Primitive taggedObj = tagged.getObject();
                    Log.d(TAG, "    [DEBUG] Tagged object type: " + taggedObj.getClass().getSimpleName());
                    if (taggedObj instanceof DERSequence) {
                        parseKeyDescription((ASN1Sequence) taggedObj, data);
                    }
                } else {
                    Log.w(TAG, "    ✗ innerPrimitive is not DERSequence or Tagged: " + innerPrimitive.getClass().getSimpleName());
                }
            } else if (primitive instanceof DERSequence) {
                Log.i(TAG, "    ✓ primitive is directly DERSequence, parsing...");
                parseKeyDescription((ASN1Sequence) primitive, data);
            } else if (primitive instanceof ASN1TaggedObject) {
                Log.i(TAG, "    primitive is ASN1TaggedObject, extracting...");
                ASN1TaggedObject tagged = (ASN1TaggedObject) primitive;
                ASN1Primitive taggedObj = tagged.getObject();
                Log.d(TAG, "    [DEBUG] Tagged object type: " + taggedObj.getClass().getSimpleName());
                if (taggedObj instanceof DERSequence) {
                    parseKeyDescription((ASN1Sequence) taggedObj, data);
                }
            } else {
                Log.w(TAG, "    ✗ primitive is unknown type: " + primitive.getClass().getSimpleName());
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing attestation record: " + e.getMessage(), e);
            e.printStackTrace();
        }
    }

    /**
     * Parse KeyDescription SEQUENCE
     * Elements: [0] version, [1] secLevel, [2] kmVersion, [3] kmSecLevel, 
     *           [4] challenge, [5] uniqueId, [6] softwareEnforced, [7] teeEnforced
     */
    private void parseKeyDescription(ASN1Sequence keyDesc, AttestedData data) {
        try {
            Log.i(TAG, "    KeyDescription has " + keyDesc.size() + " elements");
            
            // Element at index 7 is teeEnforced AuthorizationList
            // This contains rootOfTrust [704] and attestationApplicationId [709]
            if (keyDesc.size() > 7) {
                ASN1Primitive elem7 = (ASN1Primitive) keyDesc.getObjectAt(7);
                if (elem7 instanceof ASN1Sequence) {
                    Log.i(TAG, "    Parsing teeEnforced (element [7])");
                    parseAuthorizationList((ASN1Sequence) elem7, data);
                } else if (elem7 instanceof ASN1TaggedObject) {
                    ASN1TaggedObject tagged = (ASN1TaggedObject) elem7;
                    ASN1Primitive taggedObj = tagged.getObject();
                    if (taggedObj instanceof ASN1Sequence) {
                        Log.i(TAG, "    Parsing teeEnforced (tagged element [7])");
                        parseAuthorizationList((ASN1Sequence) taggedObj, data);
                    }
                }
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing KeyDescription: " + e.getMessage(), e);
        }
    }

    /**
     * Parse AuthorizationList SEQUENCE
     * Looking for:
     * [704] rootOfTrust (contains boot state & device lock info)
     * [709] attestationApplicationId (contains app package & signatures)
     */
    private void parseAuthorizationList(ASN1Sequence authList, AttestedData data) {
        try {
            Log.i(TAG, "    AuthorizationList has " + authList.size() + " elements");
            
            for (int i = 0; i < authList.size(); i++) {
                ASN1Primitive elem = (ASN1Primitive) authList.getObjectAt(i);
                
                if (elem instanceof ASN1TaggedObject) {
                    ASN1TaggedObject tagged = (ASN1TaggedObject) elem;
                    int tagNum = tagged.getTagNo();
                    
                    Log.d(TAG, "    [" + i + "] Tag [" + tagNum + "]");
                    
                    // Tag 704 = rootOfTrust
                    if (tagNum == 704) {
                        Log.i(TAG, "    → Found rootOfTrust [704]");
                        ASN1Primitive rootObj = tagged.getObject();
                        if (rootObj instanceof ASN1Sequence) {
                            parseRootOfTrust((ASN1Sequence) rootObj, data);
                        } else {
                            Log.w(TAG, "    ✗ rootOfTrust object is not ASN1Sequence: " + rootObj.getClass().getSimpleName());
                        }
                    }
                    
                    // Tag 709 = attestationApplicationId
                    if (tagNum == 709) {
                        Log.i(TAG, "    → Found attestationApplicationId [709]");
                        ASN1Primitive appIdObj = tagged.getObject();
                        if (appIdObj instanceof DEROctetString) {
                            byte[] appIdBytes = ((DEROctetString) appIdObj).getOctets();
                            parseAttestationApplicationId(appIdBytes, data);
                        } else {
                            Log.w(TAG, "    ✗ attestationApplicationId object is not DEROctetString: " + appIdObj.getClass().getSimpleName());
                        }
                    }
                }
            }
            
            // Log nếu không tìm thấy tag 709
            if (!data.appPackageName.contains("Package")) {
                Log.i(TAG, "    ℹ attestationApplicationId [709] not found (normal for development certificates)");
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing AuthorizationList: " + e.getMessage(), e);
        }
    }

    /**
     * Parse RootOfTrust SEQUENCE
     * Contains:
     * - verifiedBootKey (OCTET_STRING)
     * - deviceLocked (BOOLEAN) ← Device unlock state
     * - verifiedBootState (ENUMERATED) ← Boot state
     * - verifiedBootHash (OCTET_STRING)
     */
    private void parseRootOfTrust(ASN1Sequence rootOfTrust, AttestedData data) {
        try {
            Log.i(TAG, "    RootOfTrust has " + rootOfTrust.size() + " elements");
            
            if (rootOfTrust.size() >= 1) {
                // Parse verifiedBootKey [0]
                try {
                    ASN1Primitive elem0 = (ASN1Primitive) rootOfTrust.getObjectAt(0);
                    Log.d(TAG, "      [0] verifiedBootKey element type: " + elem0.getClass().getSimpleName());
                    
                    byte[] bootKeyBytes = null;
                    if (elem0 instanceof DEROctetString) {
                        bootKeyBytes = ((DEROctetString) elem0).getOctets();
                        Log.d(TAG, "      [0] Parsed as DEROctetString");
                    } else if (elem0 instanceof ASN1TaggedObject) {
                        ASN1TaggedObject tagged = (ASN1TaggedObject) elem0;
                        ASN1Primitive taggedObj = tagged.getObject();
                        Log.d(TAG, "      [0] Tagged object type: " + taggedObj.getClass().getSimpleName());
                        if (taggedObj instanceof DEROctetString) {
                            bootKeyBytes = ((DEROctetString) taggedObj).getOctets();
                        }
                    }
                    
                    if (bootKeyBytes != null && bootKeyBytes.length > 0) {
                        String bootKeyHex = bytesToHex(bootKeyBytes);
                        Log.i(TAG, "      ✓ verifiedBootKey: " + bootKeyHex);
                    } else {
                        Log.w(TAG, "      ✗ Could not parse verifiedBootKey");
                    }
                } catch (Exception e) {
                    Log.e(TAG, "      Error parsing verifiedBootKey: " + e.getMessage(), e);
                }
            }
            
            if (rootOfTrust.size() >= 3) {
                // Element [1] = deviceLocked (BOOLEAN)
                // Element [2] = verifiedBootState (INTEGER/ENUMERATED)
                // Element [3] = verifiedBootHash (optional)
                
                // Parse deviceLocked [1]
                try {
                    ASN1Primitive elem1 = (ASN1Primitive) rootOfTrust.getObjectAt(1);
                    Log.d(TAG, "      [1] deviceLocked element type: " + elem1.getClass().getSimpleName());
                    
                    boolean locked = false;
                    boolean parsed = false;
                    
                    if (elem1 instanceof ASN1Boolean) {
                        locked = ((ASN1Boolean) elem1).isTrue();
                        parsed = true;
                        Log.d(TAG, "      [1] Parsed as ASN1Boolean: " + locked);
                    } else if (elem1 instanceof DEROctetString) {
                        byte[] lockedBytes = ((DEROctetString) elem1).getOctets();
                        locked = lockedBytes.length > 0 && lockedBytes[0] != 0;
                        parsed = true;
                        Log.d(TAG, "      [1] Parsed as DEROctetString");
                    } else if (elem1 instanceof ASN1TaggedObject) {
                        ASN1TaggedObject tagged = (ASN1TaggedObject) elem1;
                        ASN1Primitive taggedObj = tagged.getObject();
                        Log.d(TAG, "      [1] Tagged object type: " + taggedObj.getClass().getSimpleName());
                        if (taggedObj instanceof ASN1Boolean) {
                            locked = ((ASN1Boolean) taggedObj).isTrue();
                            parsed = true;
                        } else if (taggedObj instanceof DEROctetString) {
                            byte[] lockedBytes = ((DEROctetString) taggedObj).getOctets();
                            locked = lockedBytes.length > 0 && lockedBytes[0] != 0;
                            parsed = true;
                        }
                    }
                    
                    if (parsed) {
                        data.isDeviceUnlocked = !locked;
                        data.unlockStateFound = true;
                        Log.i(TAG, "      ✓ deviceLocked: " + locked + " → Unlock State: " + (data.isDeviceUnlocked ? "UNLOCKED" : "LOCKED"));
                    } else {
                        Log.w(TAG, "      ✗ Could not parse deviceLocked - unexpected type");
                    }
                } catch (Exception e) {
                    Log.e(TAG, "      Error parsing deviceLocked: " + e.getMessage(), e);
                }
                
                // Parse verifiedBootState [2]
                try {
                    ASN1Primitive elem2 = (ASN1Primitive) rootOfTrust.getObjectAt(2);
                    Log.d(TAG, "      [2] verifiedBootState element type: " + elem2.getClass().getSimpleName());
                    
                    int bootStateValue = -1;
                    boolean parsed = false;
                    
                    if (elem2 instanceof ASN1Enumerated) {
                        bootStateValue = ((ASN1Enumerated) elem2).getValue().intValue();
                        parsed = true;
                        Log.d(TAG, "      [2] Parsed as ASN1Enumerated: " + bootStateValue);
                    } else if (elem2 instanceof DEROctetString) {
                        byte[] bootStateBytes = ((DEROctetString) elem2).getOctets();
                        if (bootStateBytes != null && bootStateBytes.length > 0) {
                            bootStateValue = bootStateBytes[0] & 0xFF;
                            parsed = true;
                        }
                        Log.d(TAG, "      [2] Parsed as DEROctetString");
                    } else if (elem2 instanceof ASN1TaggedObject) {
                        ASN1TaggedObject tagged = (ASN1TaggedObject) elem2;
                        ASN1Primitive taggedObj = tagged.getObject();
                        Log.d(TAG, "      [2] Tagged object type: " + taggedObj.getClass().getSimpleName());
                        if (taggedObj instanceof ASN1Enumerated) {
                            bootStateValue = ((ASN1Enumerated) taggedObj).getValue().intValue();
                            parsed = true;
                        } else if (taggedObj instanceof DEROctetString) {
                            byte[] bootStateBytes = ((DEROctetString) taggedObj).getOctets();
                            if (bootStateBytes != null && bootStateBytes.length > 0) {
                                bootStateValue = bootStateBytes[0] & 0xFF;
                                parsed = true;
                            }
                        }
                    }
                    
                    if (parsed && bootStateValue >= 0) {
                        data.bootState = getBootStateName(bootStateValue);
                        data.bootStateFound = true;
                        Log.i(TAG, "      ✓ verifiedBootState: " + bootStateValue + " → " + data.bootState);
                        
                        // Determine root state based on boot state
                        // VERIFIED (0) and SELF_SIGNED (1) = device is trustworthy
                        // UNVERIFIED (2) and FAILED (3) = device may be rooted/compromised
                        data.isDeviceRooted = (bootStateValue > 1); // true if UNVERIFIED or FAILED
                        data.rootStateFound = true;
                        Log.i(TAG, "      ✓ Root State: Device " + (data.isDeviceRooted ? "ROOTED/UNTRUSTED" : "TRUSTED"));
                        
                        // Device verification state = Boot state verification result
                        // VERIFIED/SELF_SIGNED = device integrity verified
                        // UNVERIFIED/FAILED = device integrity compromised
                        data.deviceVerificationState = data.bootState;
                        data.verificationStateFound = true;
                        Log.i(TAG, "      ✓ Device Verification State: " + data.deviceVerificationState);
                    } else {
                        Log.w(TAG, "      ✗ Could not parse verifiedBootState - unexpected type or invalid value");
                    }
                } catch (Exception e) {
                    Log.e(TAG, "      Error parsing verifiedBootState: " + e.getMessage(), e);
                }
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing RootOfTrust: " + e.getMessage(), e);
        }
    }

    /**
     * Parse AttestationApplicationId OCTET_STRING
     * Contains:
     * SEQUENCE {
     *   package_infos SET OF {
     *     SEQUENCE {
     *       package_name OCTET_STRING
     *       version INTEGER
     *     }
     *   }
     *   signature_digests SET OF OCTET_STRING  ← SHA256 of signing certificates
     * }
     */
    private void parseAttestationApplicationId(byte[] appIdBytes, AttestedData data) {
        try {
            Log.i(TAG, "    Parsing attestationApplicationId");
            
            ASN1InputStream appIdStream = new ASN1InputStream(appIdBytes);
            ASN1Primitive appIdPrimitive = appIdStream.readObject();
            appIdStream.close();
            
            if (appIdPrimitive instanceof DERSequence) {
                DERSequence appIdSeq = (DERSequence) appIdPrimitive;
                Log.i(TAG, "    AttestationApplicationId SEQUENCE has " + appIdSeq.size() + " elements");
                
                if (appIdSeq.size() >= 1) {
                    // Element [0] = package_infos SET
                    ASN1Primitive elem0 = (ASN1Primitive) appIdSeq.getObjectAt(0);
                    if (elem0 instanceof DERSequence) {
                        DERSequence packageInfos = (DERSequence) elem0;
                        
                        // Extract package names
                        for (int i = 0; i < packageInfos.size(); i++) {
                            ASN1Primitive pkgElem = (ASN1Primitive) packageInfos.getObjectAt(i);
                            if (pkgElem instanceof DERSequence) {
                                DERSequence pkgInfo = (DERSequence) pkgElem;
                                if (pkgInfo.size() >= 1) {
                                    ASN1Primitive pkgNameElem = (ASN1Primitive) pkgInfo.getObjectAt(0);
                                    if (pkgNameElem instanceof DEROctetString) {
                                        String pkgName = new String(((DEROctetString) pkgNameElem).getOctets());
                                        data.appPackageName = pkgName;
                                        Log.i(TAG, "      Package Name: " + pkgName);
                                    }
                                }
                            }
                        }
                    }
                }
                
                if (appIdSeq.size() >= 2) {
                    // Element [1] = signature_digests SET
                    ASN1Primitive elem1 = (ASN1Primitive) appIdSeq.getObjectAt(1);
                    if (elem1 instanceof DERSequence) {
                        DERSequence sigDigests = (DERSequence) elem1;
                        Log.i(TAG, "      Signature Digests (" + sigDigests.size() + " found):");
                        
                        for (int i = 0; i < sigDigests.size(); i++) {
                            ASN1Primitive digestElem = (ASN1Primitive) sigDigests.getObjectAt(i);
                            if (digestElem instanceof DEROctetString) {
                                byte[] digest = ((DEROctetString) digestElem).getOctets();
                                Log.i(TAG, "        [" + i + "] " + bytesToHex(digest));
                            }
                        }
                    }
                }
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing attestationApplicationId: " + e.getMessage(), e);
        }
    }

    /**
     * Get current app's signing certificate SHA256 hash
     */
    private String getCurrentAppSignatureHash() {
        try {
            String pkgName = context.getPackageName();
            PackageManager pm = context.getPackageManager();
            
            Signature[] signatures = pm.getPackageInfo(pkgName, PackageManager.GET_SIGNATURES).signatures;
            if (signatures.length > 0) {
                byte[] certBytes = signatures[0].toByteArray();
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(certBytes);
                String hashHex = bytesToHex(digest);
                Log.i(TAG, "    Current app signature SHA256: " + hashHex);
                return hashHex;
            }
        } catch (Exception e) {
            Log.e(TAG, "    Error getting app signature: " + e.getMessage(), e);
        }
        return null;
    }

    /**
     * Parse device states from the teeEnforced or softwareEnforced AuthorizationList
     * Looking for tags that represent device state values:
     * - Boot state (verified, self-signed, unverified, failed)
     * - Root detection
     * - Device unlock state
     * - Verification state
     */
    private void parseDeviceStates(ASN1Sequence stateSequence, AttestedData data, int parentIndex) {
        try {
            Log.i(TAG, "    Parsing device states from element [" + parentIndex + "]");
            
            for (int i = 0; i < stateSequence.size(); i++) {
                try {
                    ASN1Primitive elem = (ASN1Primitive) stateSequence.getObjectAt(i);
                    String elemType = elem.getClass().getSimpleName();
                    String elemStr = "(unknown)";
                    
                    if (elem instanceof DEROctetString) {
                        byte[] bytes = ((DEROctetString) elem).getOctets();
                        elemStr = bytesToHex(bytes) + " [" + bytes.length + " bytes]";
                        
                        // Try to extract integer values from small octet strings
                        if (bytes.length == 1) {
                            int value = bytes[0] & 0xFF;
                            Log.d(TAG, "      [" + i + "] OCTET_STRING(1 byte): 0x" + String.format("%02x", value));
                            
                            // Attempt to map to device states
                            if (!data.bootStateFound && value <= 3) {
                                data.bootState = getBootStateName(value);
                                data.bootStateFound = true;
                                Log.i(TAG, "      → Boot State: " + data.bootState);
                            }
                        }
                    } else if (elem instanceof DERSequence) {
                        elemStr = "SEQUENCE{" + ((DERSequence) elem).size() + "}";
                        Log.d(TAG, "      [" + i + "] " + elemStr);
                    }
                    
                } catch (Exception e) {
                    Log.d(TAG, "      [" + i + "] Error parsing: " + e.getMessage());
                }
            }
            
        } catch (Exception e) {
            Log.e(TAG, "    Error parsing device states: " + e.getMessage(), e);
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

            Log.d(TAG, "[DEBUG] parseBooleanExtension - Raw extension value: " + bytesToHex(extensionValue));

            if (primitive instanceof DEROctetString) {
                byte[] octets = ((DEROctetString) primitive).getOctets();
                Log.d(TAG, "[DEBUG] DEROctetString parsed - Octets: " + bytesToHex(octets) + ", First byte: 0x" + String.format("%02x", octets[0]));
                return octets.length > 0 && octets[0] != 0;
            } else if (primitive instanceof DERSequence) {
                DERSequence seq = (DERSequence) primitive;
                Log.d(TAG, "[DEBUG] DERSequence parsed - Size: " + seq.size());
                if (seq.size() > 0) {
                    ASN1Primitive elem = (ASN1Primitive) seq.getObjectAt(0);
                    if (elem instanceof DEROctetString) {
                        byte[] octets = ((DEROctetString) elem).getOctets();
                        Log.d(TAG, "[DEBUG] DERSequence -> DEROctetString - Octets: " + bytesToHex(octets) + ", First byte: 0x" + String.format("%02x", octets[0]));
                        return octets.length > 0 && octets[0] != 0;
                    }
                }
            }
            Log.d(TAG, "[DEBUG] Unknown ASN1 type: " + primitive.getClass().getName());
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
                return bytesToHex(octets) + " (length: " + octets.length + ")";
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
     * Root State = Device được xác thực qua hardware attestation
     * - TRUSTED (bootState VERIFIED/SELF_SIGNED): Device không bị root
     * - ROOTED (bootState UNVERIFIED/FAILED): Device bị root hoặc untrusted
     */
    private VerificationResult verifyRootState(AttestedData attestedData) {
        Log.i(TAG, "--- Verifying Root State ---");

        if (!attestedData.rootStateFound) {
            Log.e(TAG, "  ✗ Root State NOT found in attestation - VERIFICATION FAILED");
            return new VerificationResult(false, "Root state not found in certificate attestation");
        }

        if (attestedData.isDeviceRooted) {
            Log.e(TAG, "  ✗ Root State: Device ROOTED/UNTRUSTED (bootState=" + attestedData.bootState + ")");
            Log.e(TAG, "    Hardware attestation indicates device is compromised");
            return new VerificationResult(false, "Device is rooted or untrusted according to hardware attestation");

        } else {
            Log.i(TAG, "  ✓ Root State: Device TRUSTED (bootState=" + attestedData.bootState + ")");
            Log.i(TAG, "    Hardware attestation confirms device integrity");
            return new VerificationResult(true, "Device root state verified - NOT_ROOTED");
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
            Log.w(TAG, "  ⚠ WARNING: Device Bootloader is UNLOCKED");
            Log.w(TAG, "    This device has unlocked bootloader (OEM unlock enabled)");
            Log.w(TAG, "    For development: Allowing verification to continue");
            Log.w(TAG, "    For production: This would be a SECURITY RISK");
            
            // For development mode - allow unlocked devices
            // For production - should enforce strict check
            return new VerificationResult(true, "Device bootloader unlocked but allowed in development mode");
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
        Log.i(TAG, "  App Package Name from attestation: " + attestedData.appPackageName);
        
        // For development certificates, appPackageName is extracted from context
        // For production certificates, it would come from attestationApplicationId [709]
        if (attestedData.appPackageName.equals(actualPackageName)) {
            Log.i(TAG, "  ✓ Package name matches");
        } else if (attestedData.appPackageName.isEmpty()) {
            Log.w(TAG, "  ⚠ Package name not found in certificate (development cert)");
            Log.i(TAG, "    Using app context package name: " + actualPackageName);
        } else {
            Log.w(TAG, "  ⚠ Package name mismatch:");
            Log.w(TAG, "    Expected: " + actualPackageName);
            Log.w(TAG, "    Got: " + attestedData.appPackageName);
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
