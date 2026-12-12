package com.kms.module.application.port.in.envelope;

import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;

/**
 * 單筆信封加密 Inbound Port（UseCase）。
 *
 * <p>透過「OpenBao DataKey ＋ Caffeine 三維安全 DEK 快取 ＋ JVM 本地 AES-256-GCM ＋ BoundAAD」
 * 為高併發個資與中大型資料提供微秒級低延遲防呆加密。
 */
public interface SealDataUseCase {

    /**
     * 執行單筆信封加密並輸出標準 {@code kms:v1:...} 密文。
     *
     * @param command 信封加密命令物件
     * @return {@link DataSealedResult}
     */
    DataSealedResult seal(SealDataCommand command);
}
