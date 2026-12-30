# 04. 信封加密與大檔案串流加密（Envelope & Stream Encryption）

> **功能定位**：這是 `kms-module` 在 OpenBao 之上提供**最高附加價值**的業務模組——作為 80% 宿主業務系統的防呆加密入口，結合 **OpenBao DataKey**、**Caffeine DEK 三維安全快取**、**JDK 本地 AES-GCM** 與 **Google Tink `StreamingAead`**，兼顧高併發低延遲、大檔案處理與密碼學級安全。  
> **架構歸屬**：`application`（`EnvelopePort` + DataKey 編排）+ `infrastructure`（OpenBao DataKey + Caffeine + Tink + JDK JCA，無 `domain` 層）  
> **功能總覽**：[module-breakdown.md](../architecture/module-breakdown.md) ｜ **技術指南**：[tech-stack-java-springboot4-openbao.md](../architecture/tech-stack-java-springboot4-openbao.md)

---

## 1. 業務場景與解決的問題

1. **解決 OpenBao 網路延遲與高併發瓶頸**：若業務系統每秒加密 5,000 筆個資欄位，直接呼叫 OpenBao `/transit/encrypt` 會造成嚴重網路 RTT 與 OpenBao CPU 瓶頸。透過「OpenBao 產出 DEK → Caffeine 三維安全快取 → JVM 本地硬體加速 AES-256-GCM 加密」，**可將 OpenBao 呼叫量降低 1,000 倍**，延遲降至微秒級。
2. **大檔案與物件儲存安全加密**：OpenBao 不適合接收數百 MB 或數 GB 的檔案。透過 **Google Tink `StreamingAead`（Chunked AEAD）**，僅向 OpenBao 申請一把專屬一次性 DEK，即可在 JVM 本地低記憶體分塊串流加解密，並原生防範檔案截斷與區塊重排攻擊。
3. **極簡防呆 API**：業務開發者只需呼叫 `envelopePort.seal(req)` / `open(req)` 或 `sealStream` / `openStream`，完全不需接觸 Nonce、DEK 清零與版本辨識。

---

## 2. 功能清單與核心流程

### 2.1 OpenBao API 與 Java 本地組件分工

| 步驟 | 負責元件 | 具體實作 |
| :--- | :--- | :--- |
| **申請一次性 DEK** | OpenBao Transit | `POST /v1/transit/datakey/plaintext/:name`（bits=256），回傳 `plaintext` (DEK) 與 `ciphertext` (`vault:vN:...`) |
| **解開密文 DEK** | OpenBao Transit | `POST /v1/transit/decrypt/:name`，將標頭內 `encryptedDek` 還原為明文 DEK |
| **DEK 三維快取** | **Caffeine** | `CaffeineZeroizingCache`，強制控管 `TTL` + `MaxMessages` + `MaxBytes`，淘汰時 `RemovalListener` 自動 `zeroize()` |
| **單筆本地加解密** | **JDK JCA (`SunJCE`)** | `Cipher.getInstance("AES/GCM/NoPadding")`，CPU AES-NI 硬體加速，搭配 Bound AAD |
| **大檔案串流加解密** | **Google Tink** | `com.google.crypto.tink.StreamingAead`（`AesGcmHkdfStreaming`，預設 64 KiB Chunk） |

### 2.2 單筆信封加解密流程（OpenBao + Caffeine）

```mermaid
sequenceDiagram
    participant App as 宿主業務系統
    participant Env as EnvelopePort (Java)
    participant Cache as Caffeine DEK 快取
    participant OpenBao as OpenBao Transit Engine

    App->>Env: seal(keyRef, plaintext, userAad)
    Env->>Cache: 查詢可用 DEK (keyRef)
    alt 未命中 或 達 (TTL / MaxMessages / MaxBytes) 上限
        Env->>OpenBao: POST /v1/transit/datakey/plaintext/{keyName}
        OpenBao-->>Env: plaintextDek + vault:vN:... (encryptedDek)
        Env->>Cache: 寫入 Caffeine (綁定 RemovalListener -> zeroize)
    end
    Note right of Env: 產生全新 12-byte SecureRandom Nonce<br/>以 plaintextDek + BoundAAD(header, userAad) 執行本地 AES-256-GCM<br/>編碼為 kms:v1:... (mode=ENVELOPE, providerId="openbao")
    Env-->>App: SealDataResponse (kms:v1:...)

    App->>Env: open(encoded, userAad)
    Note right of Env: 解析 kms:v1 取出 keyRef, keyVersion, encryptedDek
    Env->>OpenBao: POST /v1/transit/decrypt/{keyName} (encryptedDek)
    OpenBao-->>Env: plaintextDek
    Note right of Env: 驗證 BoundAAD 並本地 AES-256-GCM 解密<br/>finally 強制 zeroize(plaintextDek)
    Env-->>App: OpenDataResponse (SecretBytes)
```

---

## 3. Application 介面與 Java DTO 規格

```java
public interface EnvelopePort {
    SealDataResponse seal(SealDataRequest request);
    OpenDataResponse open(OpenDataRequest request);

    // 大檔案串流分塊加解密（底層使用 Google Tink StreamingAead）
    OutputStream wrapEncryptingStream(SealStreamRequest request, OutputStream destination);
    InputStream wrapDecryptingStream(OpenStreamRequest request, InputStream source);
}
```

### DEK 三維安全快取設定（對應 `application.yml`）
```java
public record DekCachePolicy(
    boolean enabled,       // 預設 true
    Duration ttl,          // 預設 5 分鐘 (PT5M)
    long maxMessages,      // 預設 1,000 筆
    long maxBytes          // 預設 64 MiB (67,108,864 bytes)
) {}
```

---

## 4. 安全機制設計

### 4.1 雙重 AAD 隔離（快取共用 DEK 依然保證紀錄隔離）
* **外層（OpenBao 包裹 DEK）**：以 `keyRef + "DEK-WRAP"` 作為 `associated_data`，使快取的 DEK 可被同一把邏輯金鑰下的多筆紀錄安全共用。
* **內層（本地 DEK 加密資料）**：使用 `EnvelopeCodec.buildBoundAad(header, userAad)`，把完整 `kms:v1` 標頭與呼叫端 `userAad` 綁進 AES-GCM Tag。即使紀錄 A 與紀錄 B 共用同一把快取 DEK，密文也絕對無法交叉解密！

### 4.2 大檔案串流（Tink `StreamingAead`）
* 每次串流皆獨立向 OpenBao 申請一把專屬 DEK（**絕不進 DEK 快取**），串流結束或異常關閉時立刻 `zeroize()`。
* 串流檔頭寫入自描述 Header（包含 `providerId`、`keyRef`、`keyVersion`、`encryptedDek`、`chunkSize`），後續內容直接交由 Tink `AesGcmHkdfStreaming` 執行分塊加密與驗章，避免自寫串流分塊產生截斷或 Nonce 重用漏洞。

### 4.3 記憶體清零聯動
* Caffeine `RemovalListener` 確保過期、容量驅逐與手動刪除皆執行 `SecretBytes.zeroize()`。
* 當呼叫 `BarrierPort.seal()`、`KeyMaterialPort.rotateKey()` 或 Spring Context 關閉（`DisposableBean` / `kms.close()`）時，自動清空相關或全部快取 DEK。

---

## 5. 功能驗收情境

* [ ] 單筆 `seal` → `open` 往返驗證（涵蓋 0-byte 空明文、UTF-8 個資與 10 MB Payload）。
* [ ] 連續加密 1,000 筆資料僅觸發 **1 次** OpenBao `/datakey/plaintext` 請求；第 1,001 筆（或超過 64 MiB / 5 分鐘）自動觸發第 2 次請求，且舊 DEK 經 `RemovalListener` 確認已 `zeroize()`。
* [ ] 連續加密紀錄 A 與 B（命中同把快取 DEK），交換 `AadContext` 解密必拋 `INTEGRITY_CHECK_FAILED`。
* [ ] 呼叫 `rotateKey` 升至 `v2` 或 `barrier.seal()` 後，Caffeine DEK 快取即時失效。
* [ ] （M2）串流加密 100 MB 測試檔（低 Heap 記憶體限制下通過）；對密文檔截斷尾端、調換區塊或修改中間 1 byte，解密串流必拋 `INTEGRITY_CHECK_FAILED` 且不釋出未驗章明文。
