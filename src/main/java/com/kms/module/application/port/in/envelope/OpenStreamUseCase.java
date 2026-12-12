package com.kms.module.application.port.in.envelope;

import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import java.io.InputStream;

/**
 * 大檔案串流分塊解密 Inbound Port（UseCase）。
 *
 * <p>讀取並驗證自描述串流標頭、解開專屬 DEK、重建 BoundAAD 後以分塊串流 AEAD 邊讀邊驗章解密；
 * 若檔案尾端截斷、區塊調換或任何位元遭竄改，立即拋出 {@code IntegrityCheckFailedException}。
 */
public interface OpenStreamUseCase {

    /**
     * 包裝密文 {@link InputStream} 成為自動驗章解密串流。
     *
     * @param command 串流解密命令物件
     * @param source  讀取密文之來源輸入串流
     * @return 讀取即得驗章明文之 {@link InputStream}
     */
    InputStream wrapDecryptingStream(OpenStreamCommand command, InputStream source);
}
