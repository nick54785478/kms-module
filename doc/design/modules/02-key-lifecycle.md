# 02. 金鑰生命週期與匯入管理（Key Lifecycle & BYOK）

> **功能定位**：負責邏輯金鑰與多版本金鑰材料的建立、查詢、零停機輪換、停用恢復、BYOK 外部安全匯入與不可逆清除。  
> **實作基準**：底層由 **OpenBao Transit Secrets Engine（`/v1/transit/keys/*`）** 安全保管金鑰材料與多版本狀態，Java 端透過 **`spring-vault-core`** 封裝 `KeyMaterialPort` 並處理路徑映射與本地快取失效（BYOK 包裹搭配 Bouncy Castle）。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md) ｜ **選配 Entity 規格**：[persistence-entity-design.md](../specs/persistence-entity-design.md)

---

## 1. 業務場景與解決的問題

1. **用途專屬建鑰**：針對個資加密、JWT 簽章、Webhook HMAC 建立各自獨立的金鑰，在建立當下即鎖定 `KeyPurpose` 與 `KeyAlgorithm`，防止金鑰混用。
2. **零停機金鑰輪換（Rotation）**：定期或疑似外洩時觸發輪換，OpenBao 立即產生新版本（`v2`）作為最新加密版本，同時保留舊版（`v1`）讓既有密文無縫解密。
3. **停用與淘汰舊版本**：透過調整 OpenBao 的 `min_decryption_version` / `min_encryption_version` 阻止過舊版本繼續使用，或對廢棄金鑰執行安全清除。
4. **自有金鑰安全匯入（BYOK）**：使用 OpenBao Transit 的 **Import Key** 流程（取得 OpenBao Wrapping Public Key → 本地以 Bouncy Castle RSA-OAEP + AES-KWP 包裹 → 上傳匯入），確保匯入過程明文金鑰永不暴露。

> **與未來微服務 Domain 層的邊界**：  
> 本模組提供 OpenBao 技術操作封裝；至於「租戶配額、30 天冷靜期倒數規則、定期排程輪換策略、人工審批流」，則由外層宿主系統或未來獨立 `kms-service` 微服務的 **Domain Layer** 負責。

---

## 2. 功能清單與 OpenBao Transit API 映射

| 業務功能 | `KeyMaterialPort` 方法 | OpenBao Transit API | 說明與 Java 端處理重點 |
| :--- | :--- | :--- | :--- |
| **建立金鑰** | `createKey(req)` | `POST /v1/transit/keys/:name` | 依 `KeyAlgorithm` 映射至 OpenBao `type`（如 `aes256-gcm96`, `ed25519`, `rsa-2048`）；預設 `exportable=false`, `allow_plaintext_backup=false` |
| **查詢與列表** | `getKey` / `listKeys` | `GET /v1/transit/keys/:name` / `LIST /v1/transit/keys` | 解析各版本建立時間、公鑰 PEM、`latest_version`、`min_decryption_version` |
| **零停機輪換** | `createVersion(req)` | `POST /v1/transit/keys/:name/rotate` | OpenBao 原子遞增 `latest_version`；Java 端同步呼叫 `cache.invalidatePrefix(keyRef)` 使新 DEK 立即改用新版本 |
| **版本策略調整** | `setVersionState` / `updateConfig` | `POST /v1/transit/keys/:name/config` | 調整 `min_decryption_version`、`min_encryption_version`、`deletion_allowed`，並立即失效本地快取 |
| **BYOK 匯入** | `importVersion(req)` | `GET /v1/transit/wrapping_key` + `POST /v1/transit/keys/:name/import` | 使用 **Bouncy Castle** 執行 RSA-OAEP-SHA256 + AES-KWP (RFC 5649) 包裹後上傳，結束即 `zeroize` 原始材料 |
| **不可逆清除** | `purgeKey` / `trimVersions` | `POST /v1/transit/keys/:name/trim` 或 `DELETE /v1/transit/keys/:name` | 依操作類型裁剪低於門檻之舊版本材料或徹底清除（需先顯式開啟 `deletion_allowed` 防誤刪） |

### `KeyRef` 與 OpenBao Transit Key Name 雙向映射
* OpenBao Transit Key Name 不接受 `/` 字元。
* `OpenBaoKeyNameMapper` 提供確定性雙向轉換（如將 `projects/core/locations/global/keyRings/pii/cryptoKeys/user` 映射為 `projects__core__locations__global__keyRings__pii__cryptoKeys__user`），同時支援透過設定指定 OpenBao `transitMount`（如不同環境或租戶對應不同 Mount）。

---

## 3. Application 介面與 Java DTO 規格

```java
public interface KeyMaterialPort {
    KeyMaterialDto createKey(CreateKeyMaterialRequest request);
    Optional<KeyMaterialDto> getKey(KeyRef keyRef);
    PageDto<KeyMaterialDto> listKeys(ListKeysQuery query);

    KeyVersionDto rotateKey(RotateKeyRequest request);
    KeyVersionDto importKeyVersion(ImportKeyVersionRequest request);
    KeyMaterialDto updateKeyConfig(UpdateKeyConfigRequest request);
    void trimOlderVersions(TrimVersionsRequest request);
    void purgeKey(PurgeKeyRequest request);
}
```

### 演算法映射對照表（`KeyAlgorithm` ↔ OpenBao Transit `type`）

| `KeyPurpose` | `KeyAlgorithm` | OpenBao `type` |
| :--- | :--- | :--- |
| `ENCRYPT_DECRYPT` | `AES_256_GCM` | `aes256-gcm96` |
| `ENCRYPT_DECRYPT` | `CHACHA20_POLY1305` | `chacha20-poly1305` |
| `ASYMMETRIC_SIGN` | `ED25519` | `ed25519` |
| `ASYMMETRIC_SIGN` | `EC_P256_SHA256` | `ecdsa-p256` |
| `ASYMMETRIC_SIGN` / `ASYMMETRIC_DECRYPT` | `RSA_PSS_2048_SHA256` / `RSA_OAEP_2048_SHA256` | `rsa-2048` |
| `MAC` | `HMAC_SHA256` / `HMAC_SHA512` | `aes256-gcm96`（OpenBao Transit 支援對對稱金鑰直接做 HMAC）或 `hmac` |

---

## 4. 安全規則與功能驗收情境

### 安全規則
* **不可匯出預設**：建立金鑰時強制鎖定 `exportable = false`、`allow_plaintext_backup = false`，確保金鑰永不以明文離開 OpenBao。
* **防誤刪預設**：建立金鑰時預設 `deletion_allowed = false`；`purgeKey` 必須由呼叫端明確確認後才允許執行，防止手誤刪除線上金鑰。
* **即時快取失效**：凡呼叫 `rotateKey`、`updateKeyConfig`、`trimOlderVersions` 或 `purgeKey`，必須立刻呼叫 `CachePort.invalidatePrefix(keyRef)` 清除 Caffeine 中的舊 DEK 與公鑰。
* **BYOK 記憶體清零**：`importKeyVersion` 包裹完成後無論成功或例外，一律於 `finally` 清零原始 `SecretBytes` 與臨時 AES Ephemeral Key。

### 驗收情境（Testcontainers `openbao/openbao`）
* [ ] 使用 Google KMS 風格 `KeyRef` 成功於 OpenBao 建立 `aes256-gcm96` 與 `ed25519` 金鑰，並可透過 `getKey` / `listKeys` 還原原始 `KeyRef`。
* [ ] 呼叫 `rotateKey` 後，`latestVersion` 遞增為 `2` 且 Caffeine DEK 快取立刻失效；`v1` 歷史密文仍可解密。
* [ ] 透過 `updateKeyConfig(minDecryptionVersion = 2)` 後，再以 `v1` 密文解密被正確攔截並轉換為 `KEY_VERSION_UNUSABLE`。
* [ ] 呼叫 `trimOlderVersions(minAvailableVersion = 2)` 徹底裁剪 `v1` 材料。
* [ ] （M3）使用 Bouncy Castle 完成 OpenBao Wrapping Key 取得 → 本地包裹外部 256-bit 金鑰 → 成功匯入並可用於加解密。
