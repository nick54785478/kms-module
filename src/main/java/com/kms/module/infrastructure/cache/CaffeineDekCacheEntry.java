package com.kms.module.infrastructure.cache;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Arrays;
import java.util.Optional;

/**
 * 具備三維安全配額（TTL、MaxMessages、MaxBytes）與自動清零能力之 Caffeine DEK 快取條目。
 *
 * <p>條目持有快取專屬之明文 {@link SecretBytes}；每次快取命中皆以執行緒安全方式檢核配額、累加計數
 * 並回傳獨立複本供該次加密後即刻清零。條目失效、過期或遭驅逐時由 {@link #dispose()} 徹底歸零原始 DEK。
 */
public class CaffeineDekCacheEntry implements ZeroizingCacheEntry {

    private final SecretBytes cachedPlaintextDek;
    private final byte[] encryptedDek;
    private final int keyVersion;
    private final String providerId;
    private final long expiresAtMs;

    private long messagesUsed;
    private long bytesUsed;

    /**
     * 建立 DEK 三維安全快取條目。
     *
     * @param cachedPlaintextDek 快取擁有生命週期之明文 DEK
     * @param encryptedDek       經 KEK 包裹之密文 DEK
     * @param keyVersion         KEK 版本號
     * @param providerId         底層引擎識別名稱
     * @param expiresAtMs        到期時間（Epoch 毫秒）
     * @param initialMessages    初始已使用筆數（通常為 1）
     * @param initialBytes       初始已加密位元組數
     */
    public CaffeineDekCacheEntry(
            SecretBytes cachedPlaintextDek,
            byte[] encryptedDek,
            int keyVersion,
            String providerId,
            long expiresAtMs,
            long initialMessages,
            long initialBytes
    ) {
        this.cachedPlaintextDek = cachedPlaintextDek;
        this.encryptedDek = Arrays.copyOf(encryptedDek, encryptedDek.length);
        this.keyVersion = keyVersion;
        this.providerId = providerId;
        this.expiresAtMs = expiresAtMs;
        this.messagesUsed = initialMessages;
        this.bytesUsed = initialBytes;
    }

    /**
     * 檢核三維上限（TTL / MaxMessages / MaxBytes）並於合法時累加計數、回傳獨立複本之 DataKey。
     *
     * @param nowMs        目前時間（Epoch 毫秒）
     * @param messageBytes 本次待加密明文位元組數
     * @param maxMessages  最大允許筆數
     * @param maxBytes     最大允許位元組數
     * @return 若未超限回傳獨立複本之 {@link DataKeyGeneratedProviderResult}；否則回傳空
     */
    public synchronized Optional<DataKeyGeneratedProviderResult> tryAcquire(
            long nowMs,
            int messageBytes,
            long maxMessages,
            long maxBytes
    ) {
        if (cachedPlaintextDek.isZeroized()) {
            return Optional.empty();
        }
        if (nowMs >= expiresAtMs) {
            return Optional.empty();
        }
        if (messagesUsed + 1L > maxMessages) {
            return Optional.empty();
        }
        if (bytesUsed + messageBytes > maxBytes) {
            return Optional.empty();
        }

        byte[] dekCopy = cachedPlaintextDek.copyOut();
        try {
            SecretBytes callerCopy = SecretBytes.fromBytes(dekCopy);
            messagesUsed++;
            bytesUsed += messageBytes;
            return Optional.of(new DataKeyGeneratedProviderResult(
                    callerCopy,
                    encryptedDek,
                    keyVersion,
                    providerId
            ));
        } finally {
            Arrays.fill(dekCopy, (byte) 0);
        }
    }

    /**
     * 查詢目前此快取條目持有的 DEK 是否已完成清零（主要供測試與安全稽核驗證）。
     *
     * @return 若已清零回傳 {@code true}
     */
    public synchronized boolean isZeroized() {
        return cachedPlaintextDek.isZeroized();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public synchronized void dispose() {
        cachedPlaintextDek.zeroize();
    }
}
