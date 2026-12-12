package com.kms.module.infrastructure.crypto;

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming;
import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.KmsEngineUnavailableException;
import com.kms.module.application.shared.security.SecretBytes;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 本地高速 AEAD（JDK {@code AES/GCM/NoPadding}）與大檔案串流分塊加密（Google Tink
 * {@code AesGcmHkdfStreaming}）實作引擎。
 *
 * <p>於本地 JVM 執行硬體加速（AES-NI）之資料加解密，並確保所有中間金鑰位元組於
 * {@code finally} 區塊徹底歸零；針對串流解密遭截斷、區塊重排或竄改之情況，統一轉換為
 * {@link IntegrityCheckFailedException} 且不釋出未驗章明文。
 */
public class JcaAndTinkLocalAeadEngine {

    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int DEK_KEY_SIZE_BYTES = 32;
    private static final String HKDF_ALGO = "HmacSha256";

    private final SecureRandom secureRandom = new SecureRandom();

    /**
     * 使用本地 256-bit DEK 執行 AES-256-GCM 單筆加密（含全新隨機 12-byte Nonce）。
     *
     * @param dek       256-bit 明文 DEK
     * @param plaintext 明文位元組（允許 0-byte）
     * @param boundAad  完整標頭＋業務 AAD
     * @return {@code 12-byte nonce || ciphertext || 16-byte GCM tag}
     */
    public byte[] encryptAead(SecretBytes dek, byte[] plaintext, byte[] boundAad) {
        byte[] dekBytes = dek.copyOut();
        try {
            byte[] nonce = new byte[GCM_NONCE_BYTES];
            secureRandom.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dekBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (boundAad != null && boundAad.length > 0) {
                cipher.updateAAD(boundAad);
            }
            byte[] encrypted = cipher.doFinal(plaintext);
            byte[] combined = new byte[nonce.length + encrypted.length];
            System.arraycopy(nonce, 0, combined, 0, nonce.length);
            System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
            return combined;
        } catch (GeneralSecurityException ex) {
            throw new KmsEngineUnavailableException("Local AES-GCM encryption failed", ex);
        } finally {
            Arrays.fill(dekBytes, (byte) 0);
        }
    }

    /**
     * 使用本地 256-bit DEK 執行 AES-256-GCM 單筆驗章解密。
     *
     * @param dek               256-bit 明文 DEK
     * @param aeadCipherPayload {@code 12-byte nonce || ciphertext || 16-byte GCM tag}
     * @param boundAad          完整標頭＋業務 AAD
     * @return 解密還原後之 {@link SecretBytes}
     */
    public SecretBytes decryptAead(SecretBytes dek, byte[] aeadCipherPayload, byte[] boundAad) {
        if (aeadCipherPayload == null || aeadCipherPayload.length < GCM_NONCE_BYTES + 16) {
            throw new IntegrityCheckFailedException("Malformed local AEAD ciphertext payload");
        }
        byte[] dekBytes = dek.copyOut();
        byte[] nonce = Arrays.copyOfRange(aeadCipherPayload, 0, GCM_NONCE_BYTES);
        byte[] body = Arrays.copyOfRange(aeadCipherPayload, GCM_NONCE_BYTES, aeadCipherPayload.length);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dekBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            if (boundAad != null && boundAad.length > 0) {
                cipher.updateAAD(boundAad);
            }
            byte[] decrypted = cipher.doFinal(body);
            try {
                return SecretBytes.fromBytes(decrypted);
            } finally {
                Arrays.fill(decrypted, (byte) 0);
            }
        } catch (AEADBadTagException ex) {
            throw new IntegrityCheckFailedException("Envelope AEAD authentication failed or BoundAAD mismatch", ex);
        } catch (GeneralSecurityException ex) {
            throw new IntegrityCheckFailedException("Envelope AEAD decryption integrity check failed", ex);
        } finally {
            Arrays.fill(dekBytes, (byte) 0);
        }
    }

    /**
     * 建立 Google Tink {@link AesGcmHkdfStreaming} 分塊加密輸出串流。
     *
     * @param dek            256-bit 專屬一次性 DEK
     * @param chunkSizeBytes 密文分塊大小
     * @param boundAad       含串流標頭與業務 AAD 之 BoundAAD
     * @param destination    目標密文輸出串流
     * @return 自動分塊加密之 {@link OutputStream}
     */
    public OutputStream wrapEncryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            OutputStream destination
    ) {
        byte[] dekBytes = dek.copyOut();
        try {
            AesGcmHkdfStreaming streaming = new AesGcmHkdfStreaming(
                    dekBytes,
                    HKDF_ALGO,
                    DEK_KEY_SIZE_BYTES,
                    chunkSizeBytes,
                    0
            );
            byte[] aad = (boundAad == null) ? new byte[0] : boundAad;
            return streaming.newEncryptingStream(destination, aad);
        } catch (GeneralSecurityException | IOException ex) {
            throw new KmsEngineUnavailableException("Failed to initialize Tink StreamingAead encrypting stream", ex);
        } finally {
            Arrays.fill(dekBytes, (byte) 0);
        }
    }

    /**
     * 建立 Google Tink {@link AesGcmHkdfStreaming} 分塊驗章解密輸入串流。
     *
     * @param dek            256-bit 專屬一次性 DEK
     * @param chunkSizeBytes 密文分塊大小
     * @param boundAad       含串流標頭與業務 AAD 之 BoundAAD
     * @param source         來源密文輸入串流
     * @return 驗章失敗立即拋出 {@link IntegrityCheckFailedException} 之 {@link InputStream}
     */
    public InputStream wrapDecryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            InputStream source
    ) {
        byte[] dekBytes = dek.copyOut();
        try {
            AesGcmHkdfStreaming streaming = new AesGcmHkdfStreaming(
                    dekBytes,
                    HKDF_ALGO,
                    DEK_KEY_SIZE_BYTES,
                    chunkSizeBytes,
                    0
            );
            byte[] aad = (boundAad == null) ? new byte[0] : boundAad;
            InputStream tinkStream = streaming.newDecryptingStream(source, aad);
            return new AuthenticatingDecryptingInputStream(tinkStream);
        } catch (GeneralSecurityException | IOException ex) {
            throw new IntegrityCheckFailedException("Failed to initialize Tink StreamingAead decrypting stream", ex);
        } finally {
            Arrays.fill(dekBytes, (byte) 0);
        }
    }

    /**
     * 將 Tink 解密串流之截斷、竄改或 AAD 驗章錯誤統一轉為 {@link IntegrityCheckFailedException}。
     */
    private static final class AuthenticatingDecryptingInputStream extends FilterInputStream {

        private AuthenticatingDecryptingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            try {
                return super.read();
            } catch (IOException ex) {
                throw new IntegrityCheckFailedException("Stream ciphertext integrity check failed", ex);
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                return super.read(b, off, len);
            } catch (IOException ex) {
                throw new IntegrityCheckFailedException("Stream ciphertext integrity check failed", ex);
            }
        }
    }
}
