package com.kms.module.application.port.out.envelope;

import com.kms.module.application.shared.security.SecretBytes;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * 本地 AEAD 與大檔案串流分塊加密引擎 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>隔離 JDK JCA（{@code AES/GCM/NoPadding}）與 Google Tink（{@code AesGcmHkdfStreaming}）實作細節，
 * 讓 Application Layer 維持 100% 純 Java 無外部加密套件依賴。
 */
public interface LocalAeadEncryptorPort {

    /**
     * 使用本地 256-bit DEK 執行單筆 AES-256-GCM 加密。
     *
     * @param dek       256-bit 明文 DEK
     * @param plaintext 明文位元組（允許 0-byte 空陣列）
     * @param boundAad  含標頭與業務 AAD 之 BoundAAD 位元組
     * @return {@code 12-byte nonce || ciphertext || 16-byte GCM tag}
     */
    byte[] encryptAead(SecretBytes dek, byte[] plaintext, byte[] boundAad);

    /**
     * 使用本地 256-bit DEK 執行單筆 AES-256-GCM 驗章解密。
     *
     * @param dek               256-bit 明文 DEK
     * @param aeadCipherPayload {@code 12-byte nonce || ciphertext || 16-byte GCM tag}
     * @param boundAad          含標頭與業務 AAD 之 BoundAAD 位元組
     * @return 解密還原後之 {@link SecretBytes}
     */
    SecretBytes decryptAead(SecretBytes dek, byte[] aeadCipherPayload, byte[] boundAad);

    /**
     * 使用專屬 256-bit DEK 包裝輸出串流為分塊串流 AEAD 加密串流。
     *
     * @param dek            256-bit 專屬一次性 DEK
     * @param chunkSizeBytes 分塊大小（位元組）
     * @param boundAad       含串流標頭與業務 AAD 之 BoundAAD 位元組
     * @param destination    目標輸出串流
     * @return 分塊加密 {@link OutputStream}
     */
    OutputStream wrapEncryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            OutputStream destination
    );

    /**
     * 使用專屬 256-bit DEK 包裝輸入串流為分塊串流 AEAD 驗章解密串流。
     *
     * @param dek            256-bit 專屬一次性 DEK
     * @param chunkSizeBytes 分塊大小（位元組）
     * @param boundAad       含串流標頭與業務 AAD 之 BoundAAD 位元組
     * @param source         來源密文輸入串流
     * @return 分塊解密 {@link InputStream}
     */
    InputStream wrapDecryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            InputStream source
    );
}
