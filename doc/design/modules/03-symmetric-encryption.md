# 03. 對稱加解密與無明文重加密（Symmetric Encryption & Rewrap）

> **功能定位**：提供針對小資料（Token、設定密鑰、資料庫密碼、短個資）的直接對稱加解密、AAD 上下文防替換驗證，以及無明文暴露的密文版本升級（Rewrap）。  
> **實作基準**：底層由 **OpenBao Transit Engine（`/v1/transit/encrypt`, `/decrypt`, `/rewrap`）** 執行加解密，Java 端統一轉換並封裝為廠商無關的 **`kms:v1:...` 標準密文格式**，徹底解耦 `vault:v1:...` 鎖定。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **短機密與設定保護**：加密第三方 API Secret、OAuth Token、連線密碼等小型資料（建議 `<= 64 KiB`），金鑰全程不離開 OpenBao。
2. **擺脫 `vault:v1:` 廠商鎖定**：業務資料庫儲存的是 `kms-module` 標準化的 `kms:v1:...` 密文格式（內含 `providerId="openbao"`、`keyRef`、`keyVersion`），未來無論遷移到 GCP KMS、HSM 或獨立微服務，舊密文格式依然 100% 可識別。
3. **上下文防密文替換（AAD Binding）**：透過 `AadContext` 綁定紀錄身分（如 `{ tenant: "t01", userId: "u99" }`），防止密文被搬移至其他紀錄解密。
4. **零明文暴露版本升級（Rewrap）**：金鑰從 `v1` 輪換至 `v2` 後，批次任務直接呼叫 OpenBao `/transit/rewrap/:name` 升級密文，**Java 端與批次任務全程完全不接觸明文**。

---

## 2. 功能清單與 OpenBao Transit API 映射

| 業務功能 | `CryptoPort` 方法 | OpenBao Transit API | 說明與 Java 端處理重點 |
| :--- | :--- | :--- | :--- |
| **直接對稱加密** | `encrypt(req)` | `POST /v1/transit/encrypt/:name` | 傳入 Base64 明文與正規化 `associated_data`（AAD），將 OpenBao 回傳的 `vault:vN:...` 解析出版本號 `N` 並封裝為 `kms:v1:...` |
| **直接對稱解密** | `decrypt(req)` | `POST /v1/transit/decrypt/:name` | 解碼 `kms:v1:...` 取出 `providerId`、`keyRef` 與內部密文，連同 `associated_data` 送 OpenBao 解密並封裝為 `SecretBytes` 回傳 |
| **無明文重加密** | `rewrap(req)` | `POST /v1/transit/rewrap/:name` | **同後端（OpenBao 內版本升級）**：直接呼叫 OpenBao `/rewrap`，全程明文不離開 OpenBao；**跨後端遷移**：由 `CryptoRouter` 在受控記憶體解開後立即以新引擎加密並 `zeroize` |

### 同後端無明文 Rewrap 流程（OpenBao 原生）

```mermaid
sequenceDiagram
    participant Job as 批次升級任務
    participant Crypto as CryptoPort (Java)
    participant OpenBao as OpenBao Transit Engine

    Job->>Crypto: rewrap(kmsV1Ciphertext, aad)
    Note right of Crypto: 解碼 kms:v1 取出 keyRef, vault:v1:... 與正規化 AAD
    Crypto->>OpenBao: POST /v1/transit/rewrap/{keyName} (ciphertext, associated_data)
    Note right of OpenBao: OpenBao 內部以 v1 解開並以 latest v2 重新加密<br/>明文全程不離開 OpenBao！
    OpenBao-->>Crypto: vault:v2:...
    Note right of Crypto: 重新封裝為 kms:v1 (keyVersion=2, providerId="openbao")
    Crypto-->>Job: newKmsV1Ciphertext
```

---

## 3. Application 介面與 DTO 規格

```java
public interface SymmetricCryptoCapabilities {
    EncryptResponse encrypt(EncryptRequest request);
    DecryptResponse decrypt(DecryptRequest request);
    RewrapResponse rewrap(RewrapRequest request);
}
```

### 關鍵 Java `record` DTO
* `EncryptRequest(KeyRef keyRef, SecretBytes plaintext, AadContext aad)`
* `EncryptResponse(String encoded, int keyVersion, String providerId)`
* `DecryptRequest(String encoded, AadContext aad)`
* `DecryptResponse(SecretBytes plaintext, KeyRef keyRef, int keyVersion, String providerId)`
* `RewrapRequest(String encoded, @Nullable KeyRef targetKeyRef, AadContext aad)`

### `AadContext` 與 OpenBao `associated_data` 對接
* OpenBao Transit 的 AES-GCM / ChaCha20 支援透過 **`associated_data`** 參數傳入 Base64 編碼的 AEAD AAD（不同於用於金鑰派生的 `context` 參數）。
* Java 端固定將 `AadContext` 按鍵字典序長度前綴序列化後，合併 `keyRef` 產生確定性 `associated_data` 傳給 OpenBao，確保跨語言與跨版本 100% 一致。

---

## 4. 安全規則與功能驗收情境

### 安全規則
* **大小上限防呆**：`encrypt()` 預設限制明文 `<= 64 KiB`（避免大量資料佔用 OpenBao 網路頻寬與記憶體），超過即拋出 `INVALID_ARGUMENT` 引導改用 `EnvelopePort`。
* **錯誤統一轉換**：OpenBao 回傳解密失敗（HTTP 400 message authentication failed）統一轉換為 `KmsError(INTEGRITY_CHECK_FAILED)`，不將 OpenBao 內部細節暴露給上層業務。
* **敏感資料清零**：`encrypt` 轉換產生的暫存 Base64 buffer 與 `decrypt` 過程中的中間位元組陣列須立即清零。

### 驗收情境（Testcontainers `openbao/openbao`）
* [ ] 以 `encrypt` 加密後輸出格式必為 `kms:v1:...`（不直接暴露 `vault:v1:...`），且連續兩次加密相同明文結果不同。
* [ ] 修改密文字串任一字元、截斷或傳入不同 `AadContext`，皆正確拋出 `INTEGRITY_CHECK_FAILED`。
* [ ] 呼叫 `KeyMaterialPort.rotateKey` 升至 `v2` 後，歷史 `v1` 密文仍可正常 `decrypt`；呼叫 `rewrap` 後輸出 `keyVersion == 2` 且解密還原出完全一致的明文。
* [ ] 傳入超過 64 KiB 資料呼叫 `encrypt` 被防呆攔截並拋出 `INVALID_ARGUMENT`。
