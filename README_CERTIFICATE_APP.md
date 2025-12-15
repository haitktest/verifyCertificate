# Certificate App - Android Device Attestation

## Mô tả

Ứng dụng Android để tạo và xác minh chứng chỉ (Certificate) dựa trên Android Hardware-backed Keystore với attestation challenge.

## Tính năng chính

### 1. Tạo Certificate (Create Certificate)
- Tạo ngẫu nhiên challenge 32 bytes
- Request key pair từ Android KeyStore với attestation
- Lấy certificate chain từ hardware
- Hiển thị thông tin chi tiết của certificate

**Quy trình:**
```
Random Challenge (32 bytes)
    ↓
Generate KeyPair with Attestation Challenge
    ↓
Request Certificate Chain from KeyStore
    ↓
Display Certificate Information
```

### 2. Xác minh Certificate (Verify Certificate)
- Kiểm tra certificate chain
- Xác minh chữ ký certificate
- Trích xuất challenge từ attestation
- Kiểm tra các trạng thái:
  - Boot Status (SECURE_BOOT/UNVERIFIED_BOOT)
  - Root Status (VERIFIED/UNVERIFIED)
  - Device Status (VERIFIED/UNVERIFIED)
  - App Signature ID

**Quy trình:**
```
Certificate Chain
    ↓
Verify Time Validity
    ↓
Verify Signature
    ↓
Extract Challenge from Extension
    ↓
Verify Attestation Data
    ↓
Check Device Status
```

## Cấu trúc Project

```
app/src/main/
├── java/com/example/certificateapp/
│   ├── MainActivity.java              # UI chính với 2 nút
│   ├── CertificateManager.java        # Xử lý tạo certificate
│   └── CertificateVerifier.java       # Xử lý xác minh certificate
├── res/layout/
│   └── activity_main.xml              # Layout UI
└── AndroidManifest.xml                # Manifest file
```

## Class Details

### 1. CertificateManager
**Chứng chỉ:**
- `generateKeyPairWithAttestation(byte[] challenge)` - Tạo key pair với attestation challenge
- `getCertificateChain()` - Lấy certificate chain từ KeyStore
- `createCertificateArray(byte[] challenge)` - Tạo certificate array từ challenge
- `generateChallenge(int length)` - Tạo random challenge

**Logs:**
- Tất cả các bước được log chi tiết với `Log.i(TAG, "...")`
- Hiển thị challenge hex, key pair info, certificate details

### 2. CertificateVerifier
**Chứng chỉ:**
- `verifyCertificateChain(Certificate[])` - Xác minh toàn bộ certificate chain
- Xác minh thời gian hợp lệ
- Xác minh chữ ký
- Trích xuất challenge từ extension
- Kiểm tra trạng thái device

**Extension OIDs:**
- Attestation Challenge: `1.3.6.1.4.1.11129.2.1.4`
- Attestation Format: `1.3.6.1.4.1.11129.2.1.5`

### 3. MainActivity
**UI Elements:**
- Create Certificate Button - Nhấn để tạo certificate
- Verify Certificate Button - Nhấn để xác minh certificate
- Log Output TextView - Hiển thị tất cả logs

**Chức năng:**
- Quản lý lifecycle
- Xử lý button clicks
- Hiển thị logs trên UI
- Toast notifications

## Dependencies

```gradle
// Security
implementation("androidx.security:security-crypto:1.1.0-alpha06")
implementation("androidx.security:security-identity-credential:1.0.0-alpha01")

// Bouncycastle for X.509 parsing
implementation("org.bouncycastle:bcprov-jdk15on:1.70")
implementation("org.bouncycastle:bcutil-jdk15on:1.70")

// Material UI
implementation(libs.material)
implementation(libs.appcompat)
```

## Permissions

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.READ_PHONE_STATE" />
```

## Requirements

- Android API Level: 33+ (TIRAMISU)
- Min SDK: 33
- Target SDK: 36
- Java 11+

## Cách sử dụng

1. **Build & Run App**
   ```bash
   ./gradlew build
   ./gradlew installDebug
   ```

2. **Tạo Certificate:**
   - Nhấn nút "Create Certificate"
   - App sẽ tạo challenge 32 bytes ngẫu nhiên
   - Request key pair từ KeyStore
   - Lấy certificate chain
   - Hiển thị kết quả trên màn hình

3. **Xác minh Certificate:**
   - Nhấn nút "Verify Certificate"
   - App sẽ xác minh tất cả các điều kiện
   - Hiển thị challenge từ certificate
   - Hiển thị trạng thái device
   - Thông báo kết quả verify

## Logs

Tất cả hoạt động được log chi tiết:

```
I/CertificateManager: ===== START GENERATE KEY PAIR WITH ATTESTATION =====
I/CertificateManager: Challenge: a1b2c3d4...
I/CertificateManager: Challenge length: 32
I/CertificateManager: KeyGenParameterSpec created successfully
I/CertificateManager: KeyPair generated successfully
...
I/CertificateVerifier: ===== START VERIFY CERTIFICATE CHAIN =====
I/CertificateVerifier: Certificate chain length: 3
I/CertificateVerifier: ✓ Certificate is valid in time
I/CertificateVerifier: ✓ Signature verified with issuer certificate
...
```

## Xử lý Errors

- Nếu KeyStore không available → Exception
- Nếu challenge không khớp → Verification failed
- Nếu certificate hết hạn → Verification failed
- Nếu chữ ký không hợp lệ → Verification failed

## Future Improvements

1. Gửi certificate lên server để xác minh
2. Implement ChainValidation tuyến tính đầy đủ
3. Kiểm tra ECC public key algorithm
4. Integrate với server API
5. Lưu certificate vào database
6. Implement certificate pinning
7. Thêm UI cho advanced options

## Testing

Để test:

1. Chạy app trên physical device hoặc emulator với API 33+
2. Nhấn "Create Certificate" → Kiểm tra toast "Certificate created successfully!"
3. Nhấn "Verify Certificate" → Kiểm tra toast "Certificate verified successfully!"
4. Xem logs trong Logcat với filter "CertificateManager|CertificateVerifier|MainActivity"

---

**Author:** Assistant
**Date:** December 15, 2025
**Version:** 1.0
