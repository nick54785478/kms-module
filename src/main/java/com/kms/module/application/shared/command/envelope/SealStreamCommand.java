package com.kms.module.application.shared.command.envelope;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyRef;

/**
 * 大檔案串流分塊加密命令物件（CQRS Command）。
 *
 * @param keyRef         外層 KEK 邏輯金鑰路徑
 * @param aad            選填之 AEAD 上下文（將與串流標頭共同綁定進每個分塊驗章）
 * @param chunkSizeBytes 串流分塊大小（預設 64 KiB，允許 4 KiB ～ 4 MiB）
 */
public record SealStreamCommand(
        KeyRef keyRef,
        AadContext aad,
        int chunkSizeBytes
) {

    /**
     * 預設串流分塊大小（64 KiB）。
     */
    public static final int DEFAULT_CHUNK_SIZE_BYTES = 64 * 1024;

    /**
     * 最小允許分塊大小（4 KiB）。
     */
    public static final int MIN_CHUNK_SIZE_BYTES = 4 * 1024;

    /**
     * 最大允許分塊大小（4 MiB）。
     */
    public static final int MAX_CHUNK_SIZE_BYTES = 4 * 1024 * 1024;

    /**
     * 建構期驗證金鑰路徑與分塊大小範圍。
     *
     * @throws InvalidKmsArgumentException 當參數非法或分塊大小超界時拋出
     */
    public SealStreamCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (chunkSizeBytes < MIN_CHUNK_SIZE_BYTES || chunkSizeBytes > MAX_CHUNK_SIZE_BYTES) {
            throw new InvalidKmsArgumentException(
                    "chunkSizeBytes must be between " + MIN_CHUNK_SIZE_BYTES + " and " + MAX_CHUNK_SIZE_BYTES
            );
        }
        aad = (aad == null) ? AadContext.empty() : aad;
    }

    /**
     * 使用預設 64 KiB 分塊大小建立串流加密命令。
     *
     * @param keyRef 外層 KEK 邏輯金鑰路徑
     * @param aad    業務 AAD 上下文
     * @return {@link SealStreamCommand}
     */
    public static SealStreamCommand withDefaultChunkSize(KeyRef keyRef, AadContext aad) {
        return new SealStreamCommand(keyRef, aad, DEFAULT_CHUNK_SIZE_BYTES);
    }
}
