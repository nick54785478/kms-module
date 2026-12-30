# Outbound Port ➔ Adapter ➔ 技術實作全鏈路追蹤規格（Port-to-Adapter Traceability）

> **文件定位**：獨立於 [ports-catalog.md](./ports-catalog.md) 之底層實作追蹤手冊，逐一拉出 **模組 01～08 與橫切基礎設施** 的完整技術鏈路：  
> **`Application Service` ➔ `Outbound Port` ➔ `Outbound Adapter` ➔ `內部技術類物件` ➔ `外部框架 / SDK / 中間件`**  
> **條件組裝入口**：[KmsAutoConfiguration.java](../../../src/main/java/com/kms/module/config/KmsAutoConfiguration.java) ｜ [KmsJpaAutoConfiguration.java](../../../src/main/java/com/kms/module/config/KmsJpaAutoConfiguration.java)

---

## 模組 01：金鑰保險箱與解封管理（Vault & Seal）

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["BarrierCommandService / BarrierQueryService"] --> P1["BarrierProviderPort"]
    SVC --> PC["CacheCleanerPort"]

    P1 --> OB_A["OpenBaoBarrierProviderAdapter"]
    OB_A --> OB_C["OpenBaoSysClient -> SpringVaultOpenBaoSysClient"]
    OB_C --> OB_T["OpenBaoSysExceptionTranslator"]
    OB_C --> OB_SDK["Spring Vault Core (VaultSysOperations) -> OpenBao /v1/sys/*"]

    P1 --> MEM_A["InMemoryBarrierProviderAdapter"]
    MEM_A --> MEM_S["InMemoryBarrierStore"]
    MEM_S --> JDK["JDK JCA (SecureRandom + SHA-256)"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **初始化、Shamir 解封、封存、Rekey、狀態查詢（實機）** | [BarrierProviderPort](../../../src/main/java/com/kms/module/application/port/out/barrier/BarrierProviderPort.java) | [OpenBaoBarrierProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/barrier/OpenBaoBarrierProviderAdapter.java) | [OpenBaoSysClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoSysClient.java)<br>[SpringVaultOpenBaoSysClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoSysClient.java)<br>[OpenBaoSysExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoSysExceptionTranslator.java) | **Spring Vault Core**（`VaultOperations` / `VaultSysOperations`）➔ **OpenBao 2.6.6** `/v1/sys/*` |
| **保險箱狀態機（離線記憶體）** | [BarrierProviderPort](../../../src/main/java/com/kms/module/application/port/out/barrier/BarrierProviderPort.java) | [InMemoryBarrierProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/barrier/InMemoryBarrierProviderAdapter.java) | [InMemoryBarrierStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryBarrierStore.java) | **JDK JCA**（`SecureRandom`、`MessageDigest("SHA-256")`） |

---

## 模組 02：業務金鑰生命週期與 BYOK

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["KeyLifecycleCommandService / KeyLifecycleQueryService"] --> P1["KeyLifecycleProviderPort"]
    SVC --> P2["KeyCatalogRepositoryPort"]
    SVC --> PC["CacheCleanerPort"]

    P1 --> OB_A["OpenBaoKeyLifecycleProviderAdapter"]
    OB_A --> OB_C["OpenBaoTransitKeyClient -> SpringVaultOpenBaoTransitKeyClient"]
    OB_C --> OB_M["OpenBaoKeyNameMapper + OpenBaoTransitExceptionTranslator + PublicKeyFormatNormalizer"]
    OB_C --> OB_SDK["Spring Vault Core + JCA AESWrapPad / RSA-OAEP -> OpenBao /v1/transit/keys/*"]

    P1 --> MEM_A["InMemoryKeyLifecycleProviderAdapter"]
    MEM_A --> MEM_S["InMemoryKeyStore"]
    MEM_S --> JDK["JDK JCA (KeyPairGenerator / KeyFactory / PKCS8)"]

    P2 --> JPA_A["JpaKeyCatalogRepositoryAdapter"]
    JPA_A --> JPA_R["KeyCatalogJpaRepository + KeyCatalogEntity"]
    JPA_R --> DB["Spring Data JPA / Hibernate 7 -> MySQL kms_key_catalog"]

    P2 --> NOOP["NoopKeyCatalogRepositoryAdapter"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **建鑰、查詢、輪換、版本策略、刪除保護、裁剪、清除、BYOK（實機）** | [KeyLifecycleProviderPort](../../../src/main/java/com/kms/module/application/port/out/key/KeyLifecycleProviderPort.java) | [OpenBaoKeyLifecycleProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/key/OpenBaoKeyLifecycleProviderAdapter.java) | [OpenBaoTransitKeyClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoTransitKeyClient.java)<br>[SpringVaultOpenBaoTransitKeyClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitKeyClient.java)<br>[OpenBaoKeyNameMapper](../../../src/main/java/com/kms/module/infrastructure/openbao/mapper/OpenBaoKeyNameMapper.java)<br>[OpenBaoTransitExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoTransitExceptionTranslator.java)<br>[PublicKeyFormatNormalizer](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) | **Spring Vault Core**（`VaultOperations` / `VaultSysOperations`）<br>**JDK JCA**（RFC 5649 `AESWrapPad` ＋ `RSA-OAEP-SHA256` BYOK 包裹）➔ **OpenBao** `/v1/transit/keys/*` |
| **金鑰生命週期與 BYOK（離線記憶體）** | [KeyLifecycleProviderPort](../../../src/main/java/com/kms/module/application/port/out/key/KeyLifecycleProviderPort.java) | [InMemoryKeyLifecycleProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/key/InMemoryKeyLifecycleProviderAdapter.java) | [InMemoryKeyStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | **JDK JCA**（`KeyPairGenerator`、`KeyFactory`、`PKCS8EncodedKeySpec`、`SecureRandom`） |
| **非敏感金鑰目錄持久化（JPA 開啟）** | [KeyCatalogRepositoryPort](../../../src/main/java/com/kms/module/application/port/out/key/KeyCatalogRepositoryPort.java) | [JpaKeyCatalogRepositoryAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/key/JpaKeyCatalogRepositoryAdapter.java) | [KeyCatalogEntity](../../../src/main/java/com/kms/module/infrastructure/persistence/key/entity/KeyCatalogEntity.java)<br>[KeyCatalogJpaRepository](../../../src/main/java/com/kms/module/infrastructure/persistence/key/repository/KeyCatalogJpaRepository.java) | **Spring Data JPA** / **Hibernate ORM 7** ➔ **MySQL 8**（`kms_key_catalog`） |
| **金鑰目錄停用（JPA 關閉）** | [KeyCatalogRepositoryPort](../../../src/main/java/com/kms/module/application/port/out/key/KeyCatalogRepositoryPort.java) | [NoopKeyCatalogRepositoryAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/key/NoopKeyCatalogRepositoryAdapter.java) | 無（空實作） | Pure Java |

---

## 模組 03：對稱加解密與無明文重加密

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["SymmetricCryptoCommandService"] --> ROUTER["CryptoBackendRouterPort"]
    ROUTER --> P1["SymmetricCryptoProviderPort"]

    P1 --> OB_A["OpenBaoSymmetricCryptoProviderAdapter"]
    OB_A --> RES["ResilientCallExecutorPort (Virtual Threads Timeout + Retry)"]
    OB_A --> OB_C["OpenBaoTransitCryptoClient -> SpringVaultOpenBaoTransitCryptoClient"]
    OB_C --> OB_M["OpenBaoKeyNameMapper + OpenBaoTransitExceptionTranslator"]
    OB_C --> OB_SDK["Spring Vault Core -> OpenBao /v1/transit/encrypt,decrypt,rewrap"]

    P1 --> MEM_A["InMemorySymmetricCryptoProviderAdapter"]
    MEM_A --> MEM_S["InMemoryKeyStore"]
    MEM_S --> JDK["JDK JCA (AES/GCM/NoPadding + ChaCha20-Poly1305)"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **對稱 AEAD 加解密與 Rewrap（實機）** | [SymmetricCryptoProviderPort](../../../src/main/java/com/kms/module/application/port/out/crypto/SymmetricCryptoProviderPort.java) | [OpenBaoSymmetricCryptoProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/crypto/OpenBaoSymmetricCryptoProviderAdapter.java) | [OpenBaoTransitCryptoClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoTransitCryptoClient.java)<br>[SpringVaultOpenBaoTransitCryptoClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitCryptoClient.java)<br>[OpenBaoKeyNameMapper](../../../src/main/java/com/kms/module/infrastructure/openbao/mapper/OpenBaoKeyNameMapper.java)<br>[OpenBaoTransitExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoTransitExceptionTranslator.java) | **Spring Vault Core**（`VaultOperations`）＋ `ResilientCallExecutorAdapter` ➔ **OpenBao** `/v1/transit/{encrypt,decrypt,rewrap}` |
| **對稱 AEAD 加解密與 Rewrap（離線／副後端）** | [SymmetricCryptoProviderPort](../../../src/main/java/com/kms/module/application/port/out/crypto/SymmetricCryptoProviderPort.java) | [InMemorySymmetricCryptoProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/crypto/InMemorySymmetricCryptoProviderAdapter.java) | [InMemoryKeyStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | **JDK JCA**（`AES/GCM/NoPadding`、`ChaCha20-Poly1305`、`GCMParameterSpec`） |

---

## 模組 04：信封加密與大檔案串流加密

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["EnvelopeCryptoCommandService"] --> ROUTER["CryptoBackendRouterPort"]
    SVC --> P2["DekCacheProviderPort"]
    SVC --> P3["LocalAeadEncryptorPort"]

    ROUTER --> P1["DataKeyGeneratorPort"]
    P1 --> OB_A["OpenBaoDataKeyGeneratorAdapter"]
    OB_A --> OB_C["OpenBaoTransitDataKeyClient -> SpringVaultOpenBaoTransitDataKeyClient"]
    OB_C --> OB_SDK["Spring Vault Core + ResilientCallExecutor -> OpenBao /v1/transit/datakey"]

    P1 --> MEM_A["InMemoryDataKeyGeneratorAdapter"]
    MEM_A --> MEM_S["InMemoryKeyStore (JDK SecureRandom + AES-GCM)"]

    P2 --> CAF_A["CaffeineDekCacheProviderAdapter"]
    CAF_A --> CAF_E["CaffeineDekCacheEntry + ZeroizingCaffeineCache"]
    CAF_E --> CAF_SDK["Caffeine Cache (RemovalListener Zeroize)"]

    P3 --> TINK_A["JcaTinkLocalAeadEncryptorAdapter"]
    TINK_A --> TINK_E["JcaAndTinkLocalAeadEngine"]
    TINK_E --> TINK_SDK["JDK AES/GCM/NoPadding + Google Tink AesGcmHkdfStreaming"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **256-bit DEK 產生與解包（實機）** | [DataKeyGeneratorPort](../../../src/main/java/com/kms/module/application/port/out/envelope/DataKeyGeneratorPort.java) | [OpenBaoDataKeyGeneratorAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/envelope/OpenBaoDataKeyGeneratorAdapter.java) | [OpenBaoTransitDataKeyClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoTransitDataKeyClient.java)<br>[SpringVaultOpenBaoTransitDataKeyClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitDataKeyClient.java)<br>[OpenBaoKeyNameMapper](../../../src/main/java/com/kms/module/infrastructure/openbao/mapper/OpenBaoKeyNameMapper.java)<br>[OpenBaoTransitExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoTransitExceptionTranslator.java) | **Spring Vault Core**（`VaultOperations`）＋ `ResilientCallExecutorAdapter` ➔ **OpenBao** `/v1/transit/datakey/plaintext` & `/decrypt` |
| **DEK 產生與解包（離線／副後端）** | [DataKeyGeneratorPort](../../../src/main/java/com/kms/module/application/port/out/envelope/DataKeyGeneratorPort.java) | [InMemoryDataKeyGeneratorAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/envelope/InMemoryDataKeyGeneratorAdapter.java) | [InMemoryKeyStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | **JDK JCA**（`SecureRandom` ＋ `AES/GCM/NoPadding`） |
| **DEK 三維安全快取（TTL / 筆數 / 位元組）** | [DekCacheProviderPort](../../../src/main/java/com/kms/module/application/port/out/envelope/DekCacheProviderPort.java) | [CaffeineDekCacheProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/envelope/CaffeineDekCacheProviderAdapter.java) | [ZeroizingCaffeineCache](../../../src/main/java/com/kms/module/infrastructure/cache/ZeroizingCaffeineCache.java)<br>[CaffeineDekCacheEntry](../../../src/main/java/com/kms/module/infrastructure/cache/CaffeineDekCacheEntry.java)<br>[ZeroizingCacheEntry](../../../src/main/java/com/kms/module/infrastructure/cache/ZeroizingCacheEntry.java) | **Caffeine Cache**（驅逐自動 `Arrays.fill(0)` 記憶體清零） |
| **本地單筆 AES-GCM 與大檔案分塊串流 AEAD** | [LocalAeadEncryptorPort](../../../src/main/java/com/kms/module/application/port/out/envelope/LocalAeadEncryptorPort.java) | [JcaTinkLocalAeadEncryptorAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/envelope/JcaTinkLocalAeadEncryptorAdapter.java) | [JcaAndTinkLocalAeadEngine](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaAndTinkLocalAeadEngine.java) | **JDK JCA**（`AES/GCM/NoPadding`）<br>**Google Tink 1.16.0**（`AesGcmHkdfStreaming` + `HmacSha256`） |

---

## 模組 05：非對稱加密、數位簽章與公鑰管理

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["AsymmetricCryptoCommandService / AsymmetricCryptoQueryService"] --> P1["AsymmetricCryptoProviderPort"]
    SVC --> P2["PublicKeyCacheProviderPort"]
    SVC --> P3["LocalSignatureVerifierPort"]

    P1 --> OB_A["OpenBaoAsymmetricCryptoProviderAdapter"]
    OB_A --> OB_C["OpenBaoTransitAsymmetricClient -> SpringVaultOpenBaoTransitAsymmetricClient"]
    OB_C --> OB_M["OpenBaoKeyNameMapper + OpenBaoTransitExceptionTranslator + PublicKeyFormatNormalizer"]
    OB_C --> OB_SDK["Spring Vault Core -> OpenBao /v1/transit/sign,verify,decrypt,keys"]

    P1 --> MEM_A["InMemoryAsymmetricCryptoProviderAdapter"]
    MEM_A --> MEM_S["InMemoryKeyStore (JDK Signature + RSA-OAEP Cipher)"]

    P2 --> CAF_A["CaffeinePublicKeyCacheProviderAdapter"]
    CAF_A --> CAF_E["CaffeinePublicKeyCacheEntry + ZeroizingCaffeineCache"]

    P3 --> JCA_A["JcaLocalSignatureVerifierAdapter"]
    JCA_A --> JCA_V["JcaLocalSignatureVerifier + PublicKeyFormatNormalizer"]
    JCA_V --> JCA_SDK["JDK JCA Signature (Ed25519 / ECDSA / RSASSA-PSS)"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **私鑰簽章、公鑰匯出、RSA-OAEP 解密、降級驗章（實機）** | [AsymmetricCryptoProviderPort](../../../src/main/java/com/kms/module/application/port/out/asymmetric/AsymmetricCryptoProviderPort.java) | [OpenBaoAsymmetricCryptoProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/asymmetric/OpenBaoAsymmetricCryptoProviderAdapter.java) | [OpenBaoTransitAsymmetricClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoTransitAsymmetricClient.java)<br>[SpringVaultOpenBaoTransitAsymmetricClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitAsymmetricClient.java)<br>[OpenBaoKeyNameMapper](../../../src/main/java/com/kms/module/infrastructure/openbao/mapper/OpenBaoKeyNameMapper.java)<br>[OpenBaoTransitExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoTransitExceptionTranslator.java)<br>[PublicKeyFormatNormalizer](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) | **Spring Vault Core**（`VaultOperations`）➔ **OpenBao** `/v1/transit/{sign,verify,decrypt,keys}` |
| **非對稱簽章與私鑰解密（離線記憶體）** | [AsymmetricCryptoProviderPort](../../../src/main/java/com/kms/module/application/port/out/asymmetric/AsymmetricCryptoProviderPort.java) | [InMemoryAsymmetricCryptoProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/asymmetric/InMemoryAsymmetricCryptoProviderAdapter.java) | [InMemoryKeyStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java)<br>[PublicKeyFormatNormalizer](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java)<br>[JcaLocalSignatureVerifier](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java) | **JDK JCA**（`Signature`、`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`） |
| **標準化 X.509 公鑰本地快取** | [PublicKeyCacheProviderPort](../../../src/main/java/com/kms/module/application/port/out/asymmetric/PublicKeyCacheProviderPort.java) | [CaffeinePublicKeyCacheProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/asymmetric/CaffeinePublicKeyCacheProviderAdapter.java) | [ZeroizingCaffeineCache](../../../src/main/java/com/kms/module/infrastructure/cache/ZeroizingCaffeineCache.java)<br>[CaffeinePublicKeyCacheEntry](../../../src/main/java/com/kms/module/infrastructure/cache/CaffeinePublicKeyCacheEntry.java) | **Caffeine Cache** |
| **零網路 JVM 本地高速驗章** | [LocalSignatureVerifierPort](../../../src/main/java/com/kms/module/application/port/out/asymmetric/LocalSignatureVerifierPort.java) | [JcaLocalSignatureVerifierAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/asymmetric/JcaLocalSignatureVerifierAdapter.java) | [JcaLocalSignatureVerifier](../../../src/main/java/com/kms/module/infrastructure/crypto/JcaLocalSignatureVerifier.java)<br>[PublicKeyFormatNormalizer](../../../src/main/java/com/kms/module/infrastructure/crypto/PublicKeyFormatNormalizer.java) | **JDK JCA**（`Ed25519`、`SHA256withECDSA`、`NONEwithECDSA`、`RSASSA-PSS`） |

---

## 模組 06：訊息驗證碼（HMAC）與安全隨機數

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["MacAndRandomCommandService"] --> P1["MacAndRandomProviderPort"]

    P1 --> OB_A["OpenBaoMacAndRandomProviderAdapter"]
    OB_A --> OB_C["OpenBaoTransitMacClient -> SpringVaultOpenBaoTransitMacClient"]
    OB_C --> OB_M["OpenBaoKeyNameMapper + OpenBaoTransitExceptionTranslator"]
    OB_C --> OB_SDK["Spring Vault Core -> OpenBao /v1/transit/hmac,verify + /v1/sys/tools/random"]

    P1 --> MEM_A["InMemoryMacAndRandomProviderAdapter"]
    MEM_A --> MEM_S["InMemoryKeyStore"]
    MEM_S --> JDK["JDK JCA (Mac HmacSHA256/512 + MessageDigest.isEqual + SecureRandom)"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **HMAC 簽驗與安全隨機數（實機）** | [MacAndRandomProviderPort](../../../src/main/java/com/kms/module/application/port/out/mac/MacAndRandomProviderPort.java) | [OpenBaoMacAndRandomProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/mac/OpenBaoMacAndRandomProviderAdapter.java) | [OpenBaoTransitMacClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/OpenBaoTransitMacClient.java)<br>[SpringVaultOpenBaoTransitMacClient](../../../src/main/java/com/kms/module/infrastructure/openbao/client/impl/SpringVaultOpenBaoTransitMacClient.java)<br>[OpenBaoKeyNameMapper](../../../src/main/java/com/kms/module/infrastructure/openbao/mapper/OpenBaoKeyNameMapper.java)<br>[OpenBaoTransitExceptionTranslator](../../../src/main/java/com/kms/module/infrastructure/openbao/translator/OpenBaoTransitExceptionTranslator.java) | **Spring Vault Core**（`VaultOperations`）➔ **OpenBao** `/v1/transit/hmac`、`/v1/transit/verify`、`/v1/sys/tools/random` |
| **HMAC 簽驗與安全隨機數（離線記憶體）** | [MacAndRandomProviderPort](../../../src/main/java/com/kms/module/application/port/out/mac/MacAndRandomProviderPort.java) | [InMemoryMacAndRandomProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/mac/InMemoryMacAndRandomProviderAdapter.java) | [InMemoryKeyStore](../../../src/main/java/com/kms/module/infrastructure/memory/InMemoryKeyStore.java) | **JDK JCA**（`Mac` HmacSHA256/512、`MessageDigest.isEqual`、`SecureRandom`） |

---

## 模組 07：多保護等級路由與容錯重試

### 呼叫鏈路

```mermaid
flowchart LR
    SVC["RoutingCommandService / RoutingQueryService / Symmetric / Envelope"] --> P1["CryptoBackendRouterPort"]
    P1 --> RT_A["MultiBackendCryptoRouterAdapter"]
    RT_A --> REG["CryptoBackendRegistration (OpenBao / In-Memory / 未來 HSM)"]
    RT_A --> CONC["JDK AtomicReference + ConcurrentHashMap"]

    OB_ADAPTERS["OpenBaoSymmetric / OpenBaoDataKey Adapters"] --> P2["ResilientCallExecutorPort"]
    P2 --> RES_A["ResilientCallExecutorAdapter"]
    RES_A --> VT["JDK 21 Virtual Threads + Exponential Backoff with Jitter"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **多後端註冊、健康探測、無鎖雙讀單寫路由切換** | [CryptoBackendRouterPort](../../../src/main/java/com/kms/module/application/port/out/routing/CryptoBackendRouterPort.java) | [MultiBackendCryptoRouterAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/routing/MultiBackendCryptoRouterAdapter.java) | [CryptoBackendRegistration](../../../src/main/java/com/kms/module/infrastructure/routing/CryptoBackendRegistration.java) | **JDK Concurrency**（`AtomicReference` 無鎖切換、`ConcurrentHashMap`） |
| **遠端引擎單次逾時與指數退避重試護欄** | [ResilientCallExecutorPort](../../../src/main/java/com/kms/module/application/port/out/routing/ResilientCallExecutorPort.java) | [ResilientCallExecutorAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/routing/ResilientCallExecutorAdapter.java) | 內建重試與逾時控制 | **JDK 21 Virtual Threads**（`Executors.newVirtualThreadPerTaskExecutor`、`Future.get(timeout)`、`ThreadLocalRandom`） |

---

## 模組 08：操作稽核、防竄改雜湊鏈與 EDA 事件發布

### 呼叫鏈路

```mermaid
flowchart LR
    S01["01~07 CommandServices"] --> UC["RecordAuditEventUseCase -> AuditCommandService"]
    Q08["AuditQueryService"] --> P1["AuditTrailRepositoryPort"]

    UC -->|"1. 同步上鏈 (Fail-Closed)"| P1
    P1 --> JPA_A["JpaAuditTrailRepositoryAdapter"]
    JPA_A --> JPA_R["AuditLogJpaRepository + AuditLogEntity + CanonicalAuditJsonSerializer + JsonlAuditLogVerifier"]
    JPA_R --> DB["Spring Data JPA / MySQL kms_audit_log + Jackson 3 + SHA-256"]

    P1 --> MEM_A["HashChainAuditTrailRepositoryAdapter"]
    MEM_A --> MEM_S["HashChainAuditStore + CanonicalAuditJsonSerializer + JsonlAuditLogVerifier"]
    MEM_S --> FS["JDK NIO JSONL + Jackson 3 + SHA-256"]

    UC -->|"2. 上鏈成功後發布 EDA 事件"| P2["AuditEventPublisherPort"]
    P2 --> EVT_A["SpringEventAuditPublisherAdapter"]
    EVT_A --> BUS["Spring ApplicationEventPublisher (Event Bus)"]
    BUS --> L1["Slf4jAuditEventListener -> Slf4jAuditSink (SLF4J KMS_AUDIT)"]
    BUS -.-> L2["外部宿主 @EventListener (Kafka / SIEM / 告警)"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **SHA-256 防竄改雜湊鏈持久化、查詢與驗鏈（預設 MySQL）** | [AuditTrailRepositoryPort](../../../src/main/java/com/kms/module/application/port/out/audit/AuditTrailRepositoryPort.java) | [JpaAuditTrailRepositoryAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/JpaAuditTrailRepositoryAdapter.java) | [AuditLogEntity](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/entity/AuditLogEntity.java)<br>[AuditLogJpaRepository](../../../src/main/java/com/kms/module/infrastructure/persistence/audit/repository/AuditLogJpaRepository.java)<br>[CanonicalAuditJsonSerializer](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java)<br>[JsonlAuditLogVerifier](../../../src/main/java/com/kms/module/infrastructure/audit/JsonlAuditLogVerifier.java) | **Spring Data JPA** / **MySQL 8**（`kms_audit_log`）<br>**Jackson 3**（`JsonMapper` 字母排序）＋ **JDK** `SHA-256` |
| **雜湊鏈儲存與 JSONL 離線驗證（無資料庫模式）** | [AuditTrailRepositoryPort](../../../src/main/java/com/kms/module/application/port/out/audit/AuditTrailRepositoryPort.java) | [HashChainAuditTrailRepositoryAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/HashChainAuditTrailRepositoryAdapter.java) | [HashChainAuditStore](../../../src/main/java/com/kms/module/infrastructure/audit/HashChainAuditStore.java)<br>[CanonicalAuditJsonSerializer](../../../src/main/java/com/kms/module/infrastructure/audit/CanonicalAuditJsonSerializer.java)<br>[JsonlAuditLogVerifier](../../../src/main/java/com/kms/module/infrastructure/audit/JsonlAuditLogVerifier.java) | **JDK NIO**（`Files` JSONL 落盤）＋ **Jackson 3** ＋ `SHA-256` |
| **EDA 稽核上鏈事件發布與解耦訂閱** | [AuditEventPublisherPort](../../../src/main/java/com/kms/module/application/port/out/audit/AuditEventPublisherPort.java) | [SpringEventAuditPublisherAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/audit/SpringEventAuditPublisherAdapter.java) | 下游監聽器：[Slf4jAuditEventListener](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditEventListener.java) ➔ [Slf4jAuditSink](../../../src/main/java/com/kms/module/infrastructure/audit/Slf4jAuditSink.java) | **Spring Context**（`ApplicationEventPublisher` / `@EventListener`）<br>**SLF4J**（`KMS_AUDIT` Logger） |

---

## 橫切共用基礎設施（Cross-Cutting）

### 呼叫鏈路

```mermaid
flowchart LR
    CALLERS["01 Barrier / 02 Key / 07 Routing / ShutdownHook"] --> PC["CacheCleanerPort"]
    PC --> CAF_C["CaffeineCacheCleanerAdapter"]
    CAF_C --> ZC["ZeroizingCaffeineCache (Caffeine RemovalListener Zeroize)"]

    ALL["01~08 CommandServices + CaffeineDekCache"] --> PK["ClockProviderPort"]
    PK --> CLK_A["SystemClockProviderAdapter"]
    CLK_A --> SYS["JDK System.currentTimeMillis()"]
```

### 物件追蹤明細

| 業務功能 | Outbound Port | Outbound Adapter | 內部技術類物件 | 底層技術 / SDK / 中間件 |
| :--- | :--- | :--- | :--- | :--- |
| **跨模組安全快取清零（封存／輪換／切換後端／關機）** | [CacheCleanerPort](../../../src/main/java/com/kms/module/application/port/out/cache/CacheCleanerPort.java) | [CaffeineCacheCleanerAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/cache/CaffeineCacheCleanerAdapter.java) | [ZeroizingCaffeineCache](../../../src/main/java/com/kms/module/infrastructure/cache/ZeroizingCaffeineCache.java) | **Caffeine Cache**（前綴驅逐＋記憶體覆寫 `0x00`） |
| **統一 UTC 毫秒時間來源** | [ClockProviderPort](../../../src/main/java/com/kms/module/application/port/out/clock/ClockProviderPort.java) | [SystemClockProviderAdapter](../../../src/main/java/com/kms/module/infrastructure/adapter/clock/SystemClockProviderAdapter.java) | 無 | **JDK** `System.currentTimeMillis()` |

---

## 組裝切換規則（Configuration Layer）

所有 Outbound Port 與 Adapter 的綁定皆透過條件式自動裝配完成，無需改動任何 Application Layer 程式碼：

* **`kms.provider=openbao`（預設）**：[KmsAutoConfiguration.java](../../../src/main/java/com/kms/module/config/KmsAutoConfiguration.java) 注入 6 個 `OpenBao*Adapter`（透過 `SpringVaultOpenBao*Client` 介接 OpenBao 2.6.6）。
* **`kms.provider=in-memory`**：自動改注入 6 個 `InMemory*Adapter`（底層為 `InMemoryBarrierStore` 與 `InMemoryKeyStore`）。
* **`kms.persistence.jpa.enabled=true`（預設）**：[KmsJpaAutoConfiguration.java](../../../src/main/java/com/kms/module/config/KmsJpaAutoConfiguration.java) 優先於主配置載入，搶先注入 `JpaKeyCatalogRepositoryAdapter` 與 `JpaAuditTrailRepositoryAdapter`（MySQL 8）；關閉時自動退回 `NoopKeyCatalogRepositoryAdapter` 與 `HashChainAuditTrailRepositoryAdapter`。
