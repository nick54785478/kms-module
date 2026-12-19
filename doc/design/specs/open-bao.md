# OpenBao

是以身分驗證為基礎的開源機密與加密管理系統，也是 HashiCorp Vault 的社群分支，由 Linux 基金會相關體系託管並維持 MPL-2.0 等開放治理授權。

它主要用來集中保管資料庫密碼、API Token、TLS 憑證與金鑰，並透過 CLI（`bao`）、UI 或 HTTP API 提供權限控管與稽核紀錄。

## 緣起

最初是從 **HashiCorp Vault**（v1.14 開源版）分支（Fork）出來的專案。起因是 HashiCorp 在 2023 年 8 月將授權條款改為非開源的 BSL（Business Source License），社群與 IBM、GitLab 等企業便發起了 OpenBao，維持 **MPL 2.0**（Mozilla Public License 2.0）純開源授權，避免商業授權的法律風險。

---

## 核心定位與功能

* **與 Vault 高度相容（Drop-in Replacement）**
  * API 設計、CLI 指令、設定檔格式（HCL/JSON）以及大部分的 Client SDK（包含 Spring Cloud Vault 等 Java 生態套件）幾乎可以無痛從 Vault 遷移過來。
* **完整的機密與金鑰管理能力**
  * **靜態機密（KV Secrets Engine）**：集中存放 API Key、資料庫密碼、憑證等敏感設定，支援版本控制。
  * **動態機密（Dynamic Secrets）**：針對 MySQL、PostgreSQL、AWS、RabbitMQ 等服務，動態產生具備時效性（TTL）的臨時帳號密碼，用完即銷毀，大幅降低憑證外洩風險。
  * **加密即服務（Transit Secrets Engine / KMS 功能）**：應用程式不需自行保管金鑰，直接透過 API 將明文送給 OpenBao 加解密、簽章或驗證（常搭配信封加密架構保護資料表欄位或檔案）。
  * **PKI 憑證管理**：可作為內部私有 CA（憑證頒發機構），自動核發與輪替微服務間的 mTLS 憑證。
* **持續演進的開源特性（2026 近況）**
  * 獨立分支後，OpenBao 在 2.x 版本系列中陸續補齊並新增許多原本企業版才有的功能，例如：支援多租戶 Namespace（命名空間）與獨立的 Namespace Sealing、外掛式的 Auto Unseal KMS 機制（如 PKCS#11），以及與 Kubernetes / GitOps（如 Flux CD、External Secrets Operator）的深度整合。

---

## 常見應用場景

* **微服務架構配置治理**：取代寫死在 `application.yml` 或環境變數中的資料庫連線密碼與第三方金鑰，適合微服務或 CI/CD 環境開始出現密鑰散落、需要自動輪替或合規稽核的團隊。
* **CI/CD 管線機密注入**：在 GitLab CI 等建置階段動態取得部署憑證，可以避免在 Runner 中留下明文。
* **資料層加密（KMS）**：在需要符合個資或合規稽核的系統中，負責管理主金鑰（Master Key）與加解密金鑰輪替。

---

## 部署提醒

* **封存與重啟（Seal / Unseal）**：重啟後預設處於封存狀態，需靠 Shamir 金鑰門檻或 Auto-unseal（如 KMS / Transit）解鎖；自動化環境通常會搭配 Auto-unseal。
* **備份與稽核維運**：Raft 快照或儲存後端備份若沒有對應的金鑰／解鎖材料就無法還原；正式環境也要預先規劃稽核日誌空間與輪替，避免寫入失敗影響服務。

---

## 加密機制

OpenBao 的加密機制分為**底層儲存保護（Seal 與 Storage Barrier）**與**對外加密服務（Secrets Engines）**兩大層面，既能保護自身儲存的機密資料，也能直接替應用程式提供加解密、簽章與憑證核發。

### 1. 底層核心儲存加密（Storage Barrier 與 Seal）

所有寫入持久化後端（如 Raft、檔案系統或資料庫）的資料，都會先經過內部的 Storage Barrier 加密：

* **金鑰階層保護**：資料由內部的 Barrier Keyring 加密，而該金鑰環再由 **Root Key** 保護；Root Key 則由 **Unseal Key** 加密保護。
* **Shamir 秘密共享（Shamir Seal）**：預設將 Unseal Key 拆分為多份金鑰碎片，需達到設定的門檻數量才能重組並解鎖 Root Key。
* **自動解封（Auto-Unseal）**：支援串接外部 KMS、其他 OpenBao 實例的 Transit Seal 或支援 PKCS#11 的硬體安全模組（HSM）來自動加解密 Root Key。

### 2. Transit Secrets Engine（加密即服務 / EaaS）

Transit Secrets Engine 讓應用程式把明文送給 OpenBao 進行加解密或簽章，而**金鑰永遠不會離開 OpenBao，也不會將業務資料存入 OpenBao**：

* **對稱式加密（AEAD）**：支援 `aes128-gcm96`、`aes256-gcm96`（預設）、`chacha20-poly1305` 與 `xchacha20-poly1305`，並支援金鑰衍生（Key Derivation）與收斂加密（Convergent Encryption，相同明文與上下文產生相同密文，利於去重或索引）。
* **非對稱式簽章與驗章**：支援 `ed25519`、ECDSA（`ecdsa-p256`、`ecdsa-p384`、`ecdsa-p521`）、RSA，以及抗量子簽章演算法 **ML-DSA**（`mldsa-44`、`mldsa-65`、`mldsa-87`）。
* **雜湊、HMAC 與隨機數**：所有金鑰類型都會搭配產生獨立的 HMAC 金鑰供訊息驗證，亦提供雜湊與密碼學安全隨機位元組產生端點。
* **金鑰生命週期管理**：支援零停機金鑰輪替（Key Rotation）、將舊版密文重新封裝（Rewrap）為最新版本、BYOK（自帶金鑰匯入）與可控條件下的金鑰匯出。

### 3. PKI Secrets Engine（動態 X.509 憑證與非對稱金鑰）

PKI Secrets Engine 讓 OpenBao 扮演內部根憑證（Root CA）或中繼憑證（Intermediate CA）中心，動態簽發短效期 X.509 憑證與對應私鑰：

* **自動化核發與短效期**：服務通過身分驗證後即可透過 API 取得專屬憑證（預設支援 RSA、ECDSA 等私鑰類型），憑證過期即自動失效，大幅減少人工管理 CSR 與撤銷清單（CRL）的負擔。

### 4. 其他密碼學相關引擎

* **TOTP Secrets Engine**：可產生或儲存 TOTP 根金鑰，提供一次性密碼（OTP）的生成與驗證，用於雙因素驗證流程。
* **傳輸層加密（TLS）**：所有對外 API 與節點間（Cluster / Raft）通訊皆支援標準 TLS 與雙向 TLS（mTLS）加密保護。
