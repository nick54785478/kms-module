# 01. 金鑰保險箱與解封管理（Vault & Seal）

> **功能定位**：負責 KMS 主保險箱的啟用、鎖定、解鎖與解封憑證輪換，確保任何金鑰在未經授權解封前無法被讀取或使用。  
> **實作基準**：底層由 **OpenBao Sys API（`/v1/sys/*`）** 承擔根金鑰保險箱與 Shamir 狀態機，Java 端透過 **`spring-vault-core`** 封裝 `BarrierPort` 並聯動清零本地快取（單元測試提供 `InMemoryBarrierProvider`）。  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **首次啟用保險箱**：全新 OpenBao 節點啟動後，透過統一介面安全初始化 Root Key 與 Shamir 分片（例如 5 份取 3 份），一次性交由不同維運人員保管。
2. **重啟安全防護（預設鎖定）**：OpenBao 重啟後預設處於封存狀態（`SEALED`），即使底層 Storage（Raft / 檔案）外洩，攻擊者也無法解開裡面的金鑰。
3. **緊急鎖定（一鍵止血）**：偵測到異常時呼叫 `seal()`，同步鎖定 OpenBao 並**立刻清零 Java 應用程式端快取中的所有明文 DEK**，徹底阻斷後續加解密。
4. **人員異動更換分片（Rekey）**：持有分片的維運人員離職時，透過 OpenBao 原生 Rekey 機制更換 Shamir 分片並廢止舊分片，**無須重新加密既有業務金鑰**。

---

## 2. 功能清單與 OpenBao API 映射

| 業務功能 | `BarrierPort` 方法 | OpenBao Sys API 端點 | `spring-vault-core` / 實作方式 |
| :--- | :--- | :--- | :--- |
| **保險箱初始化** | `initialize(req)` | `POST /v1/sys/init` | `VaultSysOperations.initialize(VaultInitializationRequest)` |
| **分片解封** | `unseal(req)` | `POST /v1/sys/unseal` | `VaultSysOperations.unseal(keyShare)` |
| **緊急封存** | `seal()` | `POST /v1/sys/seal` | `VaultSysOperations.seal()` + 觸發 Java 端 `onSealListeners` 清零 Caffeine 快取 |
| **更換分片** | `rekey(req)` | `POST /v1/sys/rekey/init`, `/rekey/update` | 透過 `VaultOperations` 呼叫 OpenBao Rekey 端點 |
| **狀態查詢** | `status()` | `GET /v1/sys/seal-status` | `VaultSysOperations.getUnsealStatus()` + `isInitialized()` |

### 狀態流轉（對齊 OpenBao 生命週期）

```mermaid
stateDiagram-v2
    [*] --> UNINITIALIZED : 全新 OpenBao 節點
    [*] --> SEALED : 既有 OpenBao 節點重啟
    UNINITIALIZED --> SEALED : initialize() 完成，輸出一次性 Shamir 分片與初始 Root Token
    SEALED --> UNSEALED : 依序輸入達門檻份數之分片 (或 HSM Auto-Unseal)
    UNSEALED --> SEALED : seal() (鎖定 OpenBao + 清零 Java 本地 DEK 快取)
    UNSEALED --> UNSEALED : rekey() 更換 Shamir 分片 (不影響既有業務金鑰)
```

---

## 3. Application 介面與 Java DTO 規格

### 3.1 Inbound Port：`BarrierPort`

```java
public interface BarrierPort {
    InitializeBarrierResponse initialize(InitializeBarrierRequest request);
    BarrierStatusDto unseal(UnsealBarrierRequest request);
    BarrierStatusDto seal();
    RekeyBarrierResponse rekey(RekeyBarrierRequest request);
    BarrierStatusDto status();
}
```

### 3.2 關鍵 Java `record` DTO
* `InitializeBarrierRequest(int secretShares, int secretThreshold)`
* `InitializeBarrierResponse(BarrierStatus status, List<SecretBytes> unsealShares, SecretBytes initialRootToken)`（一次性輸出，不記錄 Log）
* `UnsealBarrierRequest(SecretBytes keyShare)`
* `BarrierStatusDto(BarrierStatus status, int progress, int threshold, int totalShares)`

---

## 4. Infrastructure 支援的 Adapters

| Adapter | 適用場景 | 實作說明 |
| :--- | :--- | :--- |
| **`OpenBaoBarrierProvider`**（主力） | 開發整合、測試、正式環境 | 使用 `spring-vault-core` 串接 OpenBao `/v1/sys/*`；支援 OpenBao 原生 **Shamir** 與 **HSM / Cloud KMS Auto-Unseal**。 |
| **`InMemoryBarrierProvider`**（測試） | 單元測試（免起 OpenBao 容器） | 以 JDK 記憶體模擬 `UNINITIALIZED / SEALED / UNSEALED` 狀態轉換與 `onSeal` 聯動。 |

---

## 5. 安全規則與功能驗收情境

### 安全規則
* **不留存分片與初始 Token**：`unseal()` 傳入的 `SecretBytes` 在 HTTP 請求送出後必須於 `finally` 立即 `zeroize()`；`initialize()` 回傳之分片與初始 Root Token 絕不寫入任何 Log 或稽核檔案。
* **封存聯動清零（Seal Cascade）**：即使 OpenBao 已被鎖定，若 Java 端 DEK 快取未清除仍可能短暫繼續本地加密——因此 `BarrierService.seal()` 必須同步呼叫 `CachePort.clearAll()`，確保記憶體零殘留。
* **權限隔離（最小權限）**：日常業務節點使用 OpenBao 的 AppRole / Kubernetes Auth 僅授予 `transit/*` 權限；只有維運工具或獨立管理節點才持有 `sys/seal`、`sys/rekey` 權限。

### 驗收情境（Testcontainers `openbao/openbao` + 單元測試）
* [ ] 啟動全新 OpenBao 容器，呼叫 `status()` 回傳 `UNINITIALIZED`，`initialize(5, 3)` 成功取得 5 份分片。
* [ ] 依序呼叫 `unseal()` 傳入 2 份分片時狀態維持 `SEALED`（`progress=2, threshold=3`）；傳入第 3 份後進入 `UNSEALED`。
* [ ] 處於 `SEALED` 時呼叫加解密必回傳 `BARRIER_SEALED`。
* [ ] 呼叫 `seal()` 後，OpenBao 進入鎖定且 Java 端 Caffeine 快取中所有 DEK 皆已被 `zeroize()` 清零。
* [ ] 驗證 `rekey` 更換分片後，舊分片無法解封，新分片解封後既有 Transit 金鑰皆可正常解密。
