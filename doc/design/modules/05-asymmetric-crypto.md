# 05. 非對稱加密、數位簽章與公鑰管理（Asymmetric Crypto & Signing）

> **功能定位**：提供私鑰永不離開 OpenBao 的數位簽章與非對稱解密，搭配 Java 本地 **Caffeine 公鑰快取高速驗章** 與 Bouncy Castle PEM / JWKS 匯出能力。  
> **實作基準**：私鑰簽章與非對稱解密由 **OpenBao Transit Engine（`/v1/transit/sign`, `/decrypt`, `GET /keys/:name`）** 執行；公鑰驗章優先於 JVM 本地透過 **JDK JCA + Caffeine 快取** 完成。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **JWT / OIDC Token 簽發與高速驗章**：認證服務透過 OpenBao 私鑰簽發 Token（私鑰永不落地也不進 JVM 記憶體）；各微服務與 API Gateway 透過 `kms-module` 拉取一次公鑰快取在本地驗章，完全不會把驗章流量打爆 OpenBao。
2. **Webhook 與合約文件防否認簽章**：以 `ED25519`、`EC_P256_SHA256` 或 `RSA_PSS_2048_SHA256` 簽章，外部系統憑標準 PEM/JWKS 公鑰即可獨立驗證。
3. **非對稱密鑰提交（RSA-OAEP）**：外部客戶端用匯出的 RSA 公鑰加密機密資料，送回後端交由 OpenBao 私鑰解密。

---

## 2. 功能清單與 OpenBao Transit API 映射

| 業務功能 | `CryptoPort` 方法 | OpenBao Transit API | Java 端實作與最佳化重點 |
| :--- | :--- | :--- | :--- |
| **數位簽章** | `sign(req)` | `POST /v1/transit/sign/:name` | 透過 `VaultTransitOperations.sign` 簽章；支援 `ed25519`、`ecdsa-p256`、`rsa-2048` (`pss`)；解開 `vault:vN:<b64sig>` 轉標準 `SignResponse` |
| **公鑰匯出** | `getPublicKey(req)` | `GET /v1/transit/keys/:name` | 解析 `keys[version].public_key`（PEM / Base64 Ed25519），透過 **Bouncy Castle** 轉換標準 PEM 與 DER；寫入 **Caffeine 公鑰快取** |
| **本地高速驗章** | `verify(req)` | （快取未命中時查 `GET /keys/:name`，可選降級走 `POST /transit/verify/:name`） | **預設在 JVM 本地以 JDK `java.security.Signature` 搭配快取公鑰驗章**，零 OpenBao 網路開銷 |
| **非對稱解密** | `asymmetricDecrypt(req)` | `POST /v1/transit/decrypt/:name`（RSA-OAEP） | 私鑰留於 OpenBao 內完成解密，明文以 `SecretBytes` 回傳 |

### 演算法支援矩陣

| `KeyPurpose` | `KeyAlgorithm` | OpenBao `type` / `signature_algorithm` |
| :--- | :--- | :--- |
| `ASYMMETRIC_SIGN` | `ED25519`（首選） | `ed25519` |
| `ASYMMETRIC_SIGN` | `EC_P256_SHA256` | `ecdsa-p256` / `sha2-256` |
| `ASYMMETRIC_SIGN` | `RSA_PSS_2048_SHA256` | `rsa-2048` / `pss` + `sha2-256` |
| `ASYMMETRIC_DECRYPT` | `RSA_OAEP_2048_SHA256` | `rsa-2048`（OAEP-SHA256） |

---

## 3. 本地公鑰快取驗章流程

```mermaid
sequenceDiagram
    participant App as 業務系統 (Gateway / Auth)
    participant Crypto as CryptoPort (Java)
    participant Cache as Caffeine 公鑰快取
    participant OpenBao as OpenBao Transit Engine

    App->>Crypto: verify(keyRef_v2, payload, signature)
    Crypto->>Cache: get("pubkey:" + keyRef + ":v2")
    alt Cache Miss
        Crypto->>OpenBao: GET /v1/transit/keys/{keyName}
        OpenBao-->>Crypto: public_key (v2)
        Note right of Crypto: 轉換為標準 Java PublicKey 物件並快取
        Crypto->>Cache: put("pubkey:" + keyRef + ":v2", publicKey)
    end
    Note right of Crypto: 直接以 JDK java.security.Signature 在本地完成驗章<br/>零網路 RTT / 零 OpenBao 負載
    Crypto-->>App: VerifyResponse(valid = true/false)
```

---

## 4. Application 介面與 Java DTO 規格

```java
public interface AsymmetricCryptoCapabilities {
    SignResponse sign(SignRequest request);
    VerifyResponse verify(VerifyRequest request);
    GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request);
    AsymmetricDecryptResponse asymmetricDecrypt(AsymmetricDecryptRequest request);
}
```

* `SignRequest(KeyRef keyRef, byte[] data, boolean prehashed)`
* `SignResponse(byte[] signature, int keyVersion, KeyAlgorithm algorithm)`
* `VerifyRequest(KeyRef keyRef, byte[] data, byte[] signature, boolean prehashed)`（`keyRef` 應包含版本號）
* `GetPublicKeyResponse(String pem, byte[] der, KeyAlgorithm algorithm, int keyVersion)`

---

## 5. 安全規則與功能驗收情境

### 安全規則
* **私鑰絕不進 JVM**：所有簽章與非對稱解密皆於 OpenBao 內部執行，Java 端僅接觸公鑰與簽章結果。
* **格式正規化**：OpenBao 的 `ed25519` 公鑰回傳為原始 32-byte Base64，而非 X.509 PEM；`OpenBaoCryptoEngine` 透過 Bouncy Castle 統一封裝為標準 X.509 SubjectPublicKeyInfo PEM/DER，確保與 JDK `KeyFactory` 及外部工具（OpenSSL / Nimbus JOSE）100% 相容。
* **版本狀態聯動**：呼叫 `KeyMaterialPort` 停用或裁剪舊版本時，同步失效 Caffeine 中對應版本的公鑰快取。

### 驗收情境（Testcontainers `openbao/openbao`）
* [ ] `ED25519`、`EC_P256_SHA256`、`RSA_PSS_2048_SHA256` 由 OpenBao 簽章後，於 JVM 本地以快取公鑰驗章通過；竄改訊息或簽章任一 bit 驗章回傳 `false`。
* [ ] 連續執行 100 次 `verify()` 僅觸發 1 次 OpenBao `GET /transit/keys` 呼叫。
* [ ] `getPublicKey()` 匯出的 PEM 可直接交由外部 OpenSSL 或 Nimbus JWT 獨立驗章成功。
* [ ] 對 `ASYMMETRIC_SIGN` 金鑰呼叫 `asymmetricDecrypt()` 必拋 `PURPOSE_MISMATCH`。
