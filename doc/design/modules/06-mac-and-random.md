# 06. 訊息驗證碼與安全隨機數（MAC & Randomness）

> **功能定位**：提供由 OpenBao 保護密鑰的對稱訊息驗證碼（HMAC）計算與驗證，以及統一的密碼學安全隨機數產生能力。  
> **實作基準**：底層由 **OpenBao Transit Engine（`/v1/transit/hmac`, `/verify`, `/random/:bytes`）** 執行（單元測試用 JDK `javax.crypto.Mac` + `MessageDigest.isEqual` + `SecureRandom`）。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **內部 API / Webhook 高速防竄改認證**：HMAC 計算快且體積小，適用於內部系統請求簽章、短效簽章 URL、Callback 驗簽。
2. **可搜尋加密盲索引（Blind Index）**：敏感欄位（手機、身分證）加密後無法直接查詢，使用 OpenBao 保管的專屬 HMAC 金鑰產生確定性雜湊作為查詢欄位，兼顧查詢與防彩虹表反查。
3. **集中式密碼學安全亂數（CSPRNG / HSM TRNG）**：產生 Session ID、一次性驗證碼、Salt 或臨時密鑰時，統一透過 KMS 介面取得高熵亂數（當 OpenBao 接有 HSM 時可取用硬體真隨機源）。

---

## 2. 功能清單與 OpenBao Transit API 映射

| 業務功能 | `CryptoPort` 方法 | OpenBao Transit API | `spring-vault-core` / 實作方式 |
| :--- | :--- | :--- | :--- |
| **產生 HMAC** | `macSign(req)` | `POST /v1/transit/hmac/:name/:algorithm` | `VaultTransitOperations.getHmac(keyName, VaultHmacRequest)`；剝除 `vault:vN:` 前綴回傳純 `byte[]` 與 `keyVersion` |
| **驗證 HMAC** | `macVerify(req)` | `POST /v1/transit/verify/:name/:algorithm` | 傳入重建的 `vault:vN:<b64hmac>` 交由 OpenBao 內部常數時間驗證（`InMemory` 測試引擎強制使用 `MessageDigest.isEqual`） |
| **產生安全隨機數** | `generateRandomBytes(req)` | `POST /v1/transit/random/:bytes` | 透過 `VaultOperations` 呼叫 OpenBao `/transit/random/{bytes}`（`format=base64`），解碼後直接封裝進 `SecretBytes` |

### 支援演算法
* `HMAC_SHA256`（對應 OpenBao `sha2-256`，輸出 32 bytes）
* `HMAC_SHA512`（對應 OpenBao `sha2-512`，輸出 64 bytes）

---

## 3. Application 介面與 Java DTO 規格

```java
public interface MacAndRandomCapabilities {
    MacSignResponse macSign(MacSignRequest request);
    MacVerifyResponse macVerify(MacVerifyRequest request);
    GenerateRandomBytesResponse generateRandomBytes(GenerateRandomBytesRequest request);
}
```

* `MacSignRequest(KeyRef keyRef, byte[] data)`
* `MacSignResponse(byte[] mac, int keyVersion, KeyAlgorithm algorithm)`
* `MacVerifyRequest(KeyRef keyRef, byte[] data, byte[] mac)`（`keyRef` 應帶入 `keyVersion` 以支援輪換期間驗證舊 Tag）
* `GenerateRandomBytesRequest(int lengthBytes, @Nullable String entropySource)`（限制 `8 <= lengthBytes <= 1024`）
* `GenerateRandomBytesResponse(SecretBytes randomBytes)`

---

## 4. 安全規則與功能驗收情境

### 安全規則
* **常數時間比對**：OpenBao 端驗證天生具備常數時間保護；Java 端 `InMemorySoftwareEngine` 亦強制透過 `java.security.MessageDigest.isEqual(a, b)` 比對，嚴禁 `Arrays.equals()`。
* **亂數結果防洩漏**：`generateRandomBytes` 一律以 `SecretBytes` 包裝，避免宿主程式碼不慎將產生的密鑰寫入 Log。
* **長度邊界保護**：拒絕 `< 8` 或 `> 1024` bytes 的亂數請求，防範濫用或資源耗盡。

### 驗收情境（Testcontainers `openbao/openbao`）
* [ ] 針對 `HMAC_SHA256` 與 `HMAC_SHA512` 驗證「簽發 → 驗證通過」與「修改資料或 MAC 任一 bit → 回傳 `valid = false`」。
* [ ] 金鑰從 `v1` 輪換至 `v2` 後，攜帶 `v1` 版本路徑仍可成功驗證歷史 HMAC，新請求自動改用 `v2` 簽發。
* [ ] 呼叫 `generateRandomBytes(32)` 回傳 32 bytes 隨機 `SecretBytes` 且 `toString()` 輸出 `"[REDACTED]"`；呼叫 `generateRandomBytes(4)` 或 `generateRandomBytes(2048)` 必拋 `INVALID_ARGUMENT`。
