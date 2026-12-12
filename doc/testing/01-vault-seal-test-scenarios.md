# 01. 金鑰保險箱與解封管理 — OpenAPI（Swagger UI）測試情境手冊

> **測試入口**：`http://localhost:8080/swagger-ui.html` → 展開 **`01. Vault & Seal (Barrier)`**  
> **對應控制器**：[BarrierController.java](../../src/main/java/com/kms/module/presentation/controller/BarrierController.java)  
> **測試目標**：直接透過 OpenAPI / Swagger UI 依序執行完整操作情境與異常邊界情境，核對回傳之 HTTP 狀態碼與 JSON 結果。

---

## 0. 白話說明：這組 API 到底是在幹嘛的？

把整個 KMS 想像成一間**存放公司所有加密鑰匙的「銀行大金庫」**。在業務系統能用 KMS 做資料加解密之前，必須先把這座金庫本身管好——這組 API 就是**管理金庫大門開關與換鎖**的工具：

| API 動作 | 銀行金庫比喻 | 真實世界什麼時候會用到？ |
| :--- | :--- | :--- |
| **`status`** | 看金庫大門開了沒 | 系統監控、維運人員確認現在是「還沒啟用」、「上鎖中（已湊幾把鑰匙）」還是「已開門運作中」。 |
| **`initialize`** | 新金庫首次啟用＋配鑰匙 | 系統**第一次安裝部署**時執行一次：把總密碼拆成 **5 把鑰匙（分片）** 分給 5 位主管，規定**至少湊齊任意 3 人**才能開門（防單人監守自盜，也不怕 1~2 人請假打不開）。 |
| **`unseal`** | 湊齊鑰匙打開金庫營業 | 每次**機器重開機／版本更新／停電復原**後，金庫為了安全會**自動上鎖**（就算硬碟被偷也解不開資料）。這時需要 3 位主管輪流輸入各自的鑰匙把金庫打開，業務系統才能恢復加解密。 |
| **`seal`** | 按下緊急封鎖按鈕 | 半夜偵測到**駭客入侵或資安異常**時，維運一鍵把金庫上鎖並清空記憶體裡暫存的鑰匙，瞬間阻斷所有解密操作（緊急止血）。 |
| **`rekey`** | 主管離職換一組新鑰匙 | 拿著鑰匙的主管**離職或懷疑鑰匙外洩**時，重新發一組新鑰匙並讓舊鑰匙立刻作廢；而且只需換金庫大門的鎖，**不用重加密公司既有的歷史資料**。 |

---

## 1. 測試前準備與端點總覽

### 1.1 兩種啟動模式與差異（必讀）

直接執行 [Application.java](../../src/main/java/com/kms/module/Application.java) 時，預設依據 [application.yml](../../src/main/resources/application.yml) 以 **`openbao` 模式** 啟動：

| 比較項目 | `openbao` 模式（預設，實機對接） | `in-memory` 模式（零依賴快速測試） |
| :--- | :--- | :--- |
| **啟動方式** | 直接執行 `Application.java`（需先啟動 `http://localhost:8200` OpenBao 容器） | 啟動參數加上 `--kms.provider=in-memory`（或環境變數 `KMS_PROVIDER=in-memory`） |
| **初始狀態** | 若本機 OpenBao 已初始化過，重啟容器後預設為 **`SEALED`**（非 `UNINITIALIZED`） | 每次重啟皆為全新 **`UNINITIALIZED`**，適合從頭完整跑情境一～五 |
| **Token 需求** | `status`、`initialize`、`unseal` 免 Token；**`seal`、`rekey` 及模組 02～06 必設 `KMS_OPENBAO_TOKEN`**（或建 `src/main/resources/application-local.yml`，已列入 `.gitignore`） | 免 Token，可直接在 Swagger UI 測試所有端點 |
| **重要提醒** | 一套 OpenBao 叢集只有**唯一一個全域 Barrier**；執行 `rekey` 會永久更換你本機 OpenBao 的解封分片（舊 `vault-cluster-*.json` 會失效），**強烈建議用 `in-memory` 測試情境三（Rekey）** | 資料只存於記憶體，關機即重置，怎麼測都不會動到本機 OpenBao |

> **跨模組連動提醒**：只要在模組 01 執行過 `POST /api/v1/kms/barrier/seal`（或重啟過 OpenBao 容器），整座金庫大門就會上鎖；接著測試 **模組 02～06** 前，請務必先透過 `POST /api/v1/kms/barrier/unseal` 將狀態解封回 `UNSEALED`！

### 1.2 Swagger UI 端點清單
1. `GET /api/v1/kms/barrier/status` — 查詢保險箱狀態
2. `POST /api/v1/kms/barrier/initialize` — 初始化保險箱
3. `POST /api/v1/kms/barrier/unseal` — 提交分片解封
4. `POST /api/v1/kms/barrier/seal` — 緊急封存保險箱
5. `POST /api/v1/kms/barrier/rekey` — 更換解封分片（Rekey）

---

## 情境一：全新系統首次啟用與 3-of-5 Shamir 解封（主流程）

> **實際應用情境**：公司剛架好一套全新的 KMS 系統，還沒設定過金庫密碼。由 5 位主管共同完成首次啟用（領取各自的一把鑰匙），接著由其中 3 位主管輸入鑰匙把金庫大門打開，讓系統正式進入可運作狀態。  
> **前置條件**：服務剛啟動，保險箱尚未初始化（建議使用 `--kms.provider=in-memory` 從 Step 1 完整體驗；若對接**已初始化過的本機 OpenBao**，Step 1 會看到 `status = "SEALED"`，請**直接跳到 Step 4**，依序貼上本機 `vault-cluster-*.json` 中的 `unseal_keys_b64` 分片完成解封即可）。

### Step 1：查詢初始狀態
* **API**：`GET /api/v1/kms/barrier/status`
* **Request Body**：無
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "UNINITIALIZED",
  "initialized": false,
  "sealed": true,
  "progress": 0,
  "threshold": 0,
  "totalShares": 0
}
```

### Step 2：初始化保險箱（產生 5 份分片，門檻 3 份）
* **API**：`POST /api/v1/kms/barrier/initialize`
* **Request Body**：
```json
{
  "secretShares": 5,
  "secretThreshold": 3
}
```
* **預期 HTTP 狀態碼**：`201 Created`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "unsealShares": [
    "<SHARE_1>",
    "<SHARE_2>",
    "<SHARE_3>",
    "<SHARE_4>",
    "<SHARE_5>"
  ],
  "initialRootToken": "s.<ROOT_TOKEN>"
}
```
* **驗證重點**：`unsealShares` 必有 **5 筆** 不重複字串、`initialRootToken` 非空，且請先記下 `<SHARE_1>` ~ `<SHARE_5>` 供後續步驟使用。

### Step 3：確認初始化後預設處於鎖定狀態
* **API**：`GET /api/v1/kms/barrier/status`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "initialized": true,
  "sealed": true,
  "progress": 0,
  "threshold": 3,
  "totalShares": 5
}
```

### Step 4：提交第 1 份分片
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "<SHARE_1>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "progress": 1,
  "threshold": 3,
  "totalShares": 5
}
```

### Step 5：提交第 2 份分片
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "<SHARE_2>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "progress": 2,
  "threshold": 3,
  "totalShares": 5
}
```

### Step 6：提交第 3 份分片（達門檻完成解封）
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "<SHARE_3>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "UNSEALED",
  "progress": 0,
  "threshold": 3,
  "totalShares": 5
}
```

### Step 7：再次查詢確認已解封
* **API**：`GET /api/v1/kms/barrier/status`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "UNSEALED",
  "initialized": true,
  "sealed": false,
  "progress": 0,
  "threshold": 3,
  "totalShares": 5
}
```

---

## 情境二：解封防呆驗證（重複分片不計數 & 錯誤分片重置進度）

> **實際應用情境**：伺服器重開機後金庫上鎖了。測試兩種常見意外——(1) 主管 A 不小心重複輸入兩次自己的鑰匙，系統不能誤以為已經有 2 位主管到場；(2) 有人不小心貼錯字元或有人拿假鑰匙亂試，系統必須立刻拒絕並**歸零目前進度**，強迫大家重新驗證。  
> **前置條件**：保險箱已初始化（3-of-5）並處於 `SEALED` 狀態（若剛完成情境一，請先呼叫一次 `POST /api/v1/kms/barrier/seal`）。

### Step 1：提交第 1 份合法分片
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：`{ "keyShare": "<SHARE_1>" }`
* **預期**：`200 OK`，`status = "SEALED"`，`progress = 1`。

### Step 2：故意重複提交同一份分片 `<SHARE_1>`
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "<SHARE_1>"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "progress": 1,
  "threshold": 3,
  "totalShares": 5
}
```
* **驗證重點**：重複分片不可累加，`progress` 必須維持 `1`。

### Step 3：故意混入錯誤／偽造分片
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "forged-wrong-share-99999"
}
```
* **預期 HTTP 狀態碼**：`400 Bad Request`
* **預期 Response JSON**：
```json
{
  "errorCode": "INTEGRITY_CHECK_FAILED",
  "message": "Invalid unseal share provided; unseal progress has been reset",
  "retryable": false
}
```

### Step 4：確認解封進度已安全歸零
* **API**：`GET /api/v1/kms/barrier/status`
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "initialized": true,
  "sealed": true,
  "progress": 0,
  "threshold": 3,
  "totalShares": 5
}
```
* **驗證重點**：`progress` 必須重置為 `0`，無法延續錯誤前累積的進度。

---

## 情境三：維運人員異動 — 更換解封分片（Rekey）並驗證舊分片失效

> **實際應用情境**：原本拿鑰匙的 5 位主管中有人離職（或組織調整改成 3 位主管、2 人即可開門）。在不中斷線上服務的前提下直接換發新鑰匙，接著故意關門重開一次，確認**離職員工的舊鑰匙已經打不開金庫**，只有新鑰匙能開門。  
> **前置條件**：保險箱已處於 `UNSEALED` 狀態（可先依情境一完成解封）。  
> **⚠️ OpenBao 實機注意**：若在 `openbao` 模式下執行此情境，OpenBao 會真正替換掉本機容器的解封分片（原本 `vault-cluster-*.json` 內的舊分片將永久失效），執行後務必立刻妥善保存回應中的 `newUnsealShares`；若僅為功能演練，建議改以 `--kms.provider=in-memory` 執行。

### Step 1：將分片規則更換為 2-of-3
* **API**：`POST /api/v1/kms/barrier/rekey`
* **Request Body**：
```json
{
  "secretShares": 3,
  "secretThreshold": 2
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "UNSEALED",
  "newUnsealShares": [
    "<NEW_SHARE_1>",
    "<NEW_SHARE_2>",
    "<NEW_SHARE_3>"
  ],
  "threshold": 2,
  "totalShares": 3
}
```
* **驗證重點**：記下 3 份新分片 `<NEW_SHARE_1>` ~ `<NEW_SHARE_3>`，且此時系統仍維持 `UNSEALED` 不中斷服務。

### Step 2：封存保險箱以進行新舊分片實測
* **API**：`POST /api/v1/kms/barrier/seal`
* **Request Body**：
```json
{
  "reason": "verify-rekey-shares"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "cachesCleared": true
}
```

### Step 3：驗證舊分片已徹底失效
* **API**：`POST /api/v1/kms/barrier/unseal`
* **Request Body**：
```json
{
  "keyShare": "<SHARE_1>"
}
```
* **預期 HTTP 狀態碼**：`400 Bad Request`
* **預期 Response JSON**：
```json
{
  "errorCode": "INTEGRITY_CHECK_FAILED",
  "message": "Invalid unseal share provided; unseal progress has been reset",
  "retryable": false
}
```

### Step 4 & Step 5：使用新分片中任意 2 份完成解封
1. `POST /api/v1/kms/barrier/unseal`，Body：`{ "keyShare": "<NEW_SHARE_1>" }`  
   → 預期 `200 OK`，`status = "SEALED"`, `progress = 1`, `threshold = 2`, `totalShares = 3`。
2. `POST /api/v1/kms/barrier/unseal`，Body：`{ "keyShare": "<NEW_SHARE_3>" }`  
   → 預期 `200 OK`，`status = "UNSEALED"`, `progress = 0`, `threshold = 2`, `totalShares = 3`。

---

## 情境四：緊急封存（帶原因 vs. 不帶 Body）

> **實際應用情境**：資安團隊收到告警懷疑系統被入侵，需要立刻切斷加解密能力止血。驗證「有填寫原因（如演練／事件編號）」以及「緊急情況下沒空填表直接送出空請求」兩種方式都能瞬間把金庫上鎖並清空記憶體快取。  
> **前置條件**：保險箱處於 `UNSEALED` 狀態。

### Case 4A：附帶封存原因
* **API**：`POST /api/v1/kms/barrier/seal`
* **Request Body**：
```json
{
  "reason": "security-incident-drill"
}
```
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "cachesCleared": true
}
```

### Case 4B：省略 Request Body（快速一鍵封存）
* **API**：`POST /api/v1/kms/barrier/seal`
* **Request Body**：空（不傳 Body）
* **預期 HTTP 狀態碼**：`200 OK`
* **預期 Response JSON**：
```json
{
  "status": "SEALED",
  "cachesCleared": true
}
```
* **收尾提醒**：本情境測完後金庫會處於 **`SEALED` 鎖定狀態**。若接下來要繼續測試 **模組 02～06**，請記得先回到 `POST /api/v1/kms/barrier/unseal` 提交分片重新解封，否則模組 02～06 會回傳 `423 Locked`（`BARRIER_SEALED`）。

---

## 情境五：異常與邊界條件測試清單（Negative Scenarios）

> **實際應用情境**：驗證各種「操作順序錯誤、填錯數字、重複執行或底層 OpenBao 斷線」時的防呆反應，確保系統回傳清楚的 HTTP 狀態碼與錯誤碼，不會當機也不會外洩敏感資訊。

可在 Swagger UI 直接逐條帶入以下測試資料，確認錯誤碼與 HTTP 狀態碼完全正確：

| 編號 | 測試情境 | 前置狀態 | 呼叫 API 與測試資料（Request Body） | 預期 HTTP 狀態碼 | 預期 `errorCode` / `retryable` |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **NEG-01** | 未初始化前嘗試解封 | `UNINITIALIZED` | `POST /api/v1/kms/barrier/unseal`<br>`{"keyShare":"any-share"}` | `409 Conflict` | `BARRIER_UNINITIALIZED`<br>`retryable: false` |
| **NEG-02** | 未初始化前嘗試封存 | `UNINITIALIZED` | `POST /api/v1/kms/barrier/seal`<br>`{"reason":"test"}` | `409 Conflict` | `BARRIER_UNINITIALIZED`<br>`retryable: false` |
| **NEG-03** | 未初始化前嘗試 Rekey | `UNINITIALIZED` | `POST /api/v1/kms/barrier/rekey`<br>`{"secretShares":3,"secretThreshold":2}` | `409 Conflict` | `BARRIER_UNINITIALIZED`<br>`retryable: false` |
| **NEG-04** | 初始化門檻大於分片總數 | 任意狀態 | `POST /api/v1/kms/barrier/initialize`<br>`{"secretShares":2,"secretThreshold":5}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **NEG-05** | 初始化分片數為 0 或超過 255 | 任意狀態 | `POST /api/v1/kms/barrier/initialize`<br>`{"secretShares":0,"secretThreshold":1}`<br>或 `{"secretShares":256,"secretThreshold":3}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **NEG-06** | 重複執行初始化 | `SEALED` 或 `UNSEALED` | `POST /api/v1/kms/barrier/initialize`<br>`{"secretShares":3,"secretThreshold":2}` | `409 Conflict` | `BARRIER_ALREADY_INITIALIZED`<br>`retryable: false` |
| **NEG-07** | 解封傳入空字串或純空白分片 | 任意狀態 | `POST /api/v1/kms/barrier/unseal`<br>`{"keyShare":""}` 或 `{"keyShare":"   "}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **NEG-08** | 封存狀態嘗試 Rekey | `SEALED` | `POST /api/v1/kms/barrier/rekey`<br>`{"secretShares":3,"secretThreshold":2}` | `423 Locked` | `BARRIER_SEALED`<br>`retryable: false` |
| **NEG-09** | Rekey 門檻大於分片總數 | `UNSEALED` | `POST /api/v1/kms/barrier/rekey`<br>`{"secretShares":2,"secretThreshold":3}` | `400 Bad Request` | `INVALID_ARGUMENT`<br>`retryable: false` |
| **NEG-10** | OpenBao 服務離線／無法連線 | OpenBao 模式且停止 OpenBao 服務 | `GET /api/v1/kms/barrier/status` | `503 Service Unavailable` | `ENGINE_UNAVAILABLE`<br>`retryable: true` |

---

## 附錄：預期錯誤回應格式與狀態碼速查

所有異常皆由全域例外處理器統一回傳以下格式（**嚴禁出現明文、分片內容或 Java 堆疊**）：

```json
{
  "errorCode": "<KMS_ERROR_CODE>",
  "message": "<脫敏後的錯誤說明>",
  "retryable": false
}
```

| HTTP Status | 對應之 `errorCode` | 意義 |
| :---: | :--- | :--- |
| `400 Bad Request` | `INVALID_ARGUMENT`、`INTEGRITY_CHECK_FAILED` | 請求參數非法、空分片、或解封分片錯誤／驗章失敗 |
| `409 Conflict` | `BARRIER_UNINITIALIZED`、`BARRIER_ALREADY_INITIALIZED` | 操作與保險箱初始化狀態衝突 |
| `423 Locked` | `BARRIER_SEALED` | 保險箱已鎖定，必須先完成解封才允許操作 |
| `503 Service Unavailable` | `ENGINE_UNAVAILABLE` | 底層 OpenBao 暫時不可用（`retryable = true`） |
| `500 Internal Server Error` | `AUDIT_HOOK_FAILED` | Fail-Closed 稽核模式下稽核記錄寫入失敗 |
