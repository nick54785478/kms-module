package com.kms.module.application.shared.dto.mac;

import com.kms.module.application.shared.security.SecretBytes;

/**
 * 密碼學安全隨機數產生結果純資料載體（Pure Data Carrier DTO）。
 *
 * <p>隨機位元組一律封裝於 {@link SecretBytes}，確保不會透過 {@code toString()} 洩漏進系統日誌，
 * 呼叫端使用完畢後應主動清零。
 *
 * @param randomBytes   安全隨機位元組載體
 * @param lengthBytes   實際產生位元組長度
 * @param entropySource 使用之熵源識別
 * @param providerId    底層引擎識別名稱
 */
public record RandomBytesGeneratedResult(
        SecretBytes randomBytes,
        int lengthBytes,
        String entropySource,
        String providerId
) {
}
