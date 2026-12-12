package com.kms.module.application.port.in.envelope;

import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import java.io.OutputStream;

/**
 * 大檔案串流分塊加密 Inbound Port（UseCase）。
 *
 * <p>每次串流皆獨立申請一把專屬一次性 DEK（絕不進快取），寫入自描述串流標頭後委由
 * 分塊串流 AEAD（Google Tink {@code AesGcmHkdfStreaming}）執行低記憶體安全加密。
 */
public interface SealStreamUseCase {

    /**
     * 包裝目標 {@link OutputStream} 成為自動分塊加密串流。
     *
     * @param command     串流加密命令物件
     * @param destination 寫入密文之目標輸出串流
     * @return 寫入明文即可自動加密之 {@link OutputStream}
     */
    OutputStream wrapEncryptingStream(SealStreamCommand command, OutputStream destination);
}
