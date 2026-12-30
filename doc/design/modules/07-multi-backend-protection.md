# 07. 多保護等級與跨後端遷移（Multi-Backend Protection & Migration）

> **功能定位**：以 **OpenBao** 作為主力後端引擎的同時，保留六角形架構的彈性——支援單元測試用 `InMemorySoftwareEngine`、未來按需擴充 `Pkcs11HsmEngine` / `GcpKmsEngine` / `RemoteKmsEngine`（升級獨立 `kms-service` 微服務），並透過雙讀單寫實現零停機跨後端遷移。  
> **實作基準**：`application/ports/out/CryptoEnginePort` + `CryptoRouter` + **Resilience4j**（逾時與退避重試）+ **Spring Boot 4.1.0 AutoConfiguration**。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **測試零依賴 vs. 正式高安全**：
   * 單元測試與本機快速開發直接注入 `InMemorySoftwareEngine`，完全不需啟動 OpenBao 容器，測試毫秒級完成。
   * 整合測試（Testcontainers）與正式環境透過 `application.yml` 切換為 `kms.primary-provider=openbao`，業務程式碼完全不動。
2. **避免單一後端鎖定與無停機遷移**：
   * 所有密文皆採 `kms:v1:...`（標頭內含 `providerId`）。未來若部分高合規客戶要求改用實體 HSM（PKCS#11）或 Google Cloud KMS，可並存多個引擎「雙讀單寫」，再用 `rewrap` 批次升級歷史密文。
3. **平滑升級為獨立 `kms-service` 微服務**：
   * 當未來在外部補上 Domain Layer 抽出獨立 `kms-service` 時，宿主端只需引入 `kms-provider-remote`（基於 Spring Framework 7 `RestClient` / `spring-grpc`）並改一行設定，**上層業務零改碼**。

---

## 2. 引擎清單與多模組分包策略

為避免依賴膨脹，每個後端引擎各自獨立為一個 Maven / Gradle 子模組，按需引入：

| 子模組 | `providerId` | 底層技術 | 狀態 / 里程碑 |
| :--- | :--- | :--- | :---: |
| **`kms-provider-openbao`**（主力） | `"openbao"` | `spring-vault-core` + OpenBao Transit / Sys API | **M1（主力預設）** |
| **`kms-core` 內建測試引擎** | `"in-memory"` | JDK JCA (`SunJCE` / `Ed25519` / `Mac`) | **M1（單元測試用）** |
| **`kms-provider-pkcs11`** | `"pkcs11"` | `SunPKCS11` / `org.xipki:ipkcs11wrapper` + SoftHSM2 / 實體 HSM | M3（選配） |
| **`kms-provider-gcp`** | `"gcp-kms"` | `com.google.cloud:google-cloud-kms` | M3（選配） |
| **`kms-provider-remote`** | `"remote"` | Spring 7 `@HttpExchange` `RestClient` / `spring-grpc` | M3（微服務化選配） |

---

## 3. 雙讀單寫路由與容錯保護

### 3.1 `CryptoRouter` 跨引擎路由機制

```mermaid
flowchart LR
    WriteReq["寫入請求 (seal / encrypt / sign)"] --> Router["CryptoRouter (Java)"]
    ReadReq["讀取請求 (open / decrypt / verify)"] --> Router

    Router -->|"寫入走 primaryProvider (例: openbao)"| OpenBao["OpenBaoCryptoEngine"]
    Router -->|"讀取依 kms:v1 providerId='openbao'"| OpenBao
    Router -->|"讀取依 kms:v1 providerId='gcp-kms'"| Gcp["GcpKmsEngine"]
    Router -->|"讀取依 kms:v1 providerId='pkcs11'"| Hsm["Pkcs11HsmEngine"]
```

### 3.2 Resilience4j 容錯策略（針對 OpenBao / 遠端引擎）
* **逾時控制（`TimeLimiter`）**：預設單次 OpenBao 呼叫逾時 `5s`，防止網路掛起拖垮宿主執行緒（JDK 21/25 Virtual Threads 下尤佳）。
* **精準重試（`Retry`）**：**僅對 `KmsErrorCode.ENGINE_UNAVAILABLE`（連線中斷、HTTP 502/503/504、逾時）執行指數退避 + Jitter 重試**（預設最多 3 次，初始延遲 50ms）；對 `BARRIER_SEALED`、`INTEGRITY_CHECK_FAILED`、`KEY_NOT_FOUND` 等確定性錯誤 0 重試立即返回。

---

## 4. Application 擴充介面（Outbound Port：`CryptoEnginePort`）

```java
public interface CryptoEnginePort {
    String providerId();
    ProtectionLevel protectionLevel();
    boolean supports(KeyPurpose purpose, KeyAlgorithm algorithm);

    // 金鑰生命週期操作
    KeyMaterialDto createKey(CreateKeyMaterialRequest request);
    Optional<KeyMaterialDto> getKey(KeyRef keyRef);
    PageDto<KeyMaterialDto> listKeys(ListKeysQuery query);
    KeyVersionDto rotateKey(RotateKeyRequest request);
    KeyVersionDto importKeyVersion(ImportKeyVersionRequest request);
    KeyMaterialDto updateKeyConfig(UpdateKeyConfigRequest request);
    void trimOlderVersions(TrimVersionsRequest request);
    void purgeKey(PurgeKeyRequest request);

    // 密碼學運算操作
    EngineEncryptResult encrypt(KeyRef keyRef, SecretBytes plaintext, byte[] aad);
    SecretBytes decrypt(KeyRef keyRef, int version, byte[] rawCiphertext, byte[] aad);
    EngineEncryptResult rewrap(KeyRef keyRef, byte[] rawCiphertext, byte[] aad);
    EngineDataKeyResult generateDataKey(KeyRef keyRef, int keyBytes, byte[] aad);
    SecretBytes decryptDataKey(KeyRef keyRef, int version, byte[] encryptedDek, byte[] aad);

    SignResponse sign(SignRequest request);
    boolean verifyRemote(VerifyRequest request);
    GetPublicKeyResponse getPublicKey(KeyRef keyRef);
    SecretBytes asymmetricDecrypt(KeyRef keyRef, byte[] ciphertext);

    MacSignResponse macSign(MacSignRequest request);
    boolean macVerify(MacVerifyRequest request);
    SecretBytes generateRandomBytes(int lengthBytes);
}
```

---

## 5. 合規測試與驗收情境（`kms-conformance-tests`）

所有引擎實作（包含主力 `OpenBaoCryptoEngine`、`InMemorySoftwareEngine` 與任何未來自寫引擎）皆須通過同一套 JUnit 合規測試：

* [ ] `OpenBaoCryptoEngine` 透過 Testcontainers（`openbao/openbao`）100% 通過全套合規測試。
* [ ] `InMemorySoftwareEngine` 100% 通過同一套合規測試，確保本機單元測試行為與 OpenBao 一致。
* [ ] 雙引擎並存測試：同時註冊 `in-memory` 與 `openbao`，切換 `primaryProvider` 後舊密文可正常解密，且 `rewrap` 可將舊引擎密文無縫遷移至 `openbao`。
* [ ] 網路故障測試：模擬 OpenBao 暫時回傳 HTTP 503 兩次後恢復，Resilience4j 正確重試並成功完成加解密；遇 HTTP 400（驗章失敗）則 0 重試立即拋出 `INTEGRITY_CHECK_FAILED`。
