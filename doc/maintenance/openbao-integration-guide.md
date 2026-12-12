# OpenBao 中間件介接與本機實測操作指南

> **適用環境**：`openbao/openbao:2.6.6`（對應您的獨立中間件位置 `D:\桌面\中間件\kms`）＋ `kms-module`（Java 21 + Spring Boot 4.1.0）  
> **架構定位**：OpenBao 為獨立部署之加密與安全中間件，`kms-module` 透過 `spring-vault-core` HTTP Client（`OpenBaoSysClient` / `OpenBaoTransitKeyClient`）進行無狀態介接。

---

## 1. 部署拓撲總覽

```text
┌───────────────────────────────────────────────────────────────────┐
│  KMS 服務主啟動入口 (com.kms.module.Application)                   │
│  HTTP :8080  ──▶  Swagger UI: http://localhost:8080/swagger-ui.html│
│                                                                   │
│  kms-module (Hexagonal Infrastructure Extension / SDK)            │
│    ├─ BarrierController      ──▶ OpenBaoBarrierProviderAdapter    │
│    └─ KeyLifecycleController ──▶ OpenBaoKeyLifecycleProviderAdapter│
└───────────────────────────────┬───────────────────────────────────┘
                                │ HTTP / TLS  (kms.openbao.uri)
                                │ Header: X-Vault-Token (KMS_OPENBAO_TOKEN)
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│  獨立 OpenBao 中間件容器 (kms-openbao / openbao/openbao:2.6.6)     │
│  Port :8200  ──▶  Web UI: http://localhost:8200/ui/               │
│  Storage: Raft (kms-node-1)                                       │
│  Secrets Engine: transit/ (支援首次呼叫自動冪等啟用)                │
└───────────────────────────────────────────────────────────────────┘
```

---

## 2. 關鍵組態屬性說明

本模組透過 [KmsProperties.java](../../src/main/java/com/kms/module/config/KmsProperties.java) 提供 `kms.openbao.*` 組態：

| 屬性路徑 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `kms.provider` | `openbao` | 後端引擎切換（`openbao` 正式／實機，`in-memory` 零依賴開發測試） |
| `kms.openbao.uri` | `http://localhost:8200` | OpenBao 服務端點（正式環境請改用 `https://`） |
| `kms.openbao.token` | `""` | OpenBao 認證 Token，**嚴禁硬編碼於程式碼或提交至 Git**，務必透過環境變數 `KMS_OPENBAO_TOKEN` 注入 |
| `kms.openbao.transit-mount` | `transit` | OpenBao Transit Secrets Engine 掛載路徑 |
| `kms.openbao.auto-enable-transit` | `true` | 首次執行金鑰操作時自動檢查並冪等啟用 `transit` 引擎（若 Token 僅具最小業務權限且已由維運預先掛載，亦會平滑放行） |
| `kms.openbao.connection-timeout` | `5s` | HTTP 連線逾時 |
| `kms.openbao.read-timeout` | `10s` | HTTP 讀取逾時 |
| `kms.persistence.jpa.enabled` | `false` | 是否額外同步非敏感金鑰目錄至關聯式資料庫（`kms_key_catalog`） |

---

## 3. 本機實機啟動步驟（對接 `D:\桌面\中間件\kms`）

### Step 1：確認 OpenBao 中間件已啟動並完成解封
在 `D:\桌面\中間件\kms` 目錄啟動容器：
```powershell
docker compose up -d
```
確認 `http://localhost:8200/v1/sys/seal-status` 回傳 `"initialized": true`、`"sealed": false`（若重開機後變為 `"sealed": true`，可到 `http://localhost:8200/ui/` 或直接呼叫本模組 `POST /api/v1/kms/barrier/unseal` 提交 3 份分片解封）。

### Step 2：以安全方式注入 `KMS_OPENBAO_TOKEN`（二擇一）

* **方式 A（推薦，環境變數注入）**：
  於 PowerShell 或 IDE Run Configuration 設定環境變數：
  ```powershell
  $env:KMS_OPENBAO_URI = "http://localhost:8200"
  $env:KMS_OPENBAO_TOKEN = "<您的 OpenBao Token>"
  ```
* **方式 B（本機專用覆寫檔，已列入 `.gitignore`）**：
  建立 `src/main/resources/application-local.yml`（此檔已被 `.gitignore` 排除，不會推上 Git）：
  ```yaml
  kms:
    openbao:
      uri: http://localhost:8200
      token: "<您的 OpenBao Token>"
  ```

### Step 3：啟動 Web 伺服器並開啟 Swagger UI
在任何 IDE（IntelliJ IDEA / VS Code / Eclipse）直接執行主啟動類別，或使用 `mvn spring-boot:run`：
* [Application.java](../../src/main/java/com/kms/module/Application.java)
* [application.yml](../../src/main/resources/application.yml)

啟動後即可直接開啟瀏覽器實測：
* **Swagger UI**：`http://localhost:8080/swagger-ui.html`
  * `01. Vault & Seal (Barrier)` → 直接操作 OpenBao 保險箱狀態查詢、解封、封存
  * `02. Key Lifecycle & BYOK` → 直接在 OpenBao Transit 建立、查詢、輪換、裁剪、清除與 BYOK 匯入業務金鑰（首次呼叫自動掛載 `transit/`）
  * `03. Symmetric Encryption & Rewrap` → 直接呼叫 OpenBao Transit `/encrypt`、`/decrypt`、`/rewrap`（產出廠商無關 `kms:v1:...` 密文與 AAD 綁定驗證）
  * `04. Envelope & Stream Encryption` → 透過 OpenBao DataKey ＋ Caffeine DEK 三維快取執行高速信封加解密，並支援檔案上傳 Google Tink 串流分塊加解密
  * `05. Asymmetric Crypto & Signing` → OpenBao 私鑰數位簽章（Ed25519 / ECDSA P-256 / RSA-PSS）、本地 Caffeine 公鑰快取高速驗章、X.509 公鑰匯出與 RSA-OAEP 解密
  * `06. MAC & Randomness` → OpenBao Transit `/hmac`、`/verify`（常數時間比對）與 `/random/:bytes` 高熵安全隨機數
  * `07. Multi-Backend Routing & Migration` → 盤點已註冊多後端引擎與健康狀態、動態切換主力寫入後端（雙讀單寫）與跨後端密文遷移（支援 `kms.resilience.*` 容錯重試與逾時護欄）
  * `08. Security Audit & Hash Chain` → 查詢跨模組脫敏稽核事件雜湊鏈（含本地快取命中 `cacheHit=true`）、即時驗證 SHA-256 防竄改雜湊鏈與快取命中率觀測指標

---

## 4. 執行實機端對端整合測試

專案內建 [OpenBaoLiveIntegrationTest.java](../../src/test/java/com/kms/module/infrastructure/adapter/OpenBaoLiveIntegrationTest.java)（預設離線建置時略過，不影響 CI）：

```powershell
$env:KMS_OPENBAO_LIVE_TEST = "true"
$env:KMS_OPENBAO_TOKEN = "<您的 OpenBao Token>"
mvn test -Dtest=OpenBaoLiveIntegrationTest
```

測試將自動對 `http://localhost:8200` 驗證狀態查詢、自動啟用 `transit`、AES-256-GCM / Ed25519 / HMAC-SHA256 建鑰、輪換、門檻更新、裁剪與真實 RSA-4096 + AES-KWP BYOK 匯入，並於結束後自動清除所有暫時測試金鑰。

---

## 5. 宿主 Spring Boot 專案引入 SDK 範例

當其他業務微服務透過 Maven 引入 `com.kms:kms-module` 後，只需在宿主專案 `application.yml` 加入以下設定即可自動裝配所有 UseCase：

```yaml
kms:
  provider: openbao
  openbao:
    uri: ${KMS_OPENBAO_URI:http://kms-openbao:8200}
    token: ${KMS_OPENBAO_TOKEN}
    transit-mount: transit
    auto-enable-transit: false # 正式環境建議由維運預先啟用 transit 並授予最小權限 Token
  web:
    enabled: false             # 業務微服務若不對外暴露 KMS REST API，可設為 false
```

---

## 6. 正式環境資安強化建議

1. **切勿在生產環境使用 Root Token**：建議在 OpenBao 建立專屬最小權限 Policy（僅開放 `transit/keys/*`、`transit/wrapping_key`、`transit/encrypt/*`、`transit/decrypt/*` 等必要路徑），並透過 AppRole / Kubernetes Auth 動態簽發短效 Token。
2. **啟用 TLS / mTLS**：正式部署請於 `config.hcl` 移除 `tls_disable = 1`，改配內部 CA 憑證並以 `https://` 連線。
3. **妥善保管金鑰下載檔**：`vault-cluster-*.json` 內含完整 Unseal Shares 與 Root Token，已於 `.gitignore` 嚴格阻擋提交，建議線下分發給對應保管主管後自本機磁碟安全刪除。
