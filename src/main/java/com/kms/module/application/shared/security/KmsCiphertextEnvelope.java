package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * 廠商無關之標準密文封裝安全基元（{@code kms:v1:...}）。
 *
 * <p>將底層引擎（如 OpenBao {@code vault:vN:...} 或記憶體 AEAD 原始位元組）統一包裝為自我描述的
 * {@code kms:v1:<Base64Url>} 字串，內含 {@code providerId}、{@code keyRef}、{@code keyVersion} 與
 * 原始引擎密文負載，徹底消除業務資料庫對特定廠商格式（如 {@code vault:v1:}）的鎖定。
 */
public final class KmsCiphertextEnvelope {

    /**
     * 標準密文格式前綴（版本 1）。
     */
    public static final String PREFIX_V1 = "kms:v1:";

    private static final byte FORMAT_VERSION_BYTE = 0x01;
    private static final int MAX_ENVELOPE_DECODED_BYTES = 256 * 1024;

    private final String providerId;
    private final KeyRef keyRef;
    private final int keyVersion;
    private final byte[] rawPayload;

    private KmsCiphertextEnvelope(String providerId, KeyRef keyRef, int keyVersion, byte[] rawPayload) {
        this.providerId = providerId;
        this.keyRef = keyRef;
        this.keyVersion = keyVersion;
        this.rawPayload = Arrays.copyOf(rawPayload, rawPayload.length);
    }

    /**
     * 建立標準密文封裝實例。
     *
     * @param providerId 產出此密文的底層引擎識別（例如 {@code openbao}、{@code in-memory}）
     * @param keyRef     邏輯金鑰路徑（自動移除版本段保留 canonical path）
     * @param keyVersion 加密時實際使用之金鑰版本號（必須大於等於 1）
     * @param rawPayload 底層引擎產出之原始密文負載（不可為空）
     * @return {@link KmsCiphertextEnvelope}
     */
    public static KmsCiphertextEnvelope create(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            byte[] rawPayload
    ) {
        if (providerId == null || providerId.isBlank()) {
            throw new InvalidKmsArgumentException("providerId must not be null or blank");
        }
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyVersion < 1) {
            throw new InvalidKmsArgumentException("keyVersion must be >= 1");
        }
        if (rawPayload == null || rawPayload.length == 0) {
            throw new InvalidKmsArgumentException("rawPayload must not be null or empty");
        }
        return new KmsCiphertextEnvelope(providerId.trim(), keyRef.withoutVersion(), keyVersion, rawPayload);
    }

    /**
     * 編碼為標準 {@code kms:v1:<Base64Url>} 字串。
     *
     * @return 廠商無關之標準密文字串
     */
    public String encode() {
        byte[] providerBytes = providerId.getBytes(StandardCharsets.UTF_8);
        byte[] keyPathBytes = keyRef.canonicalKeyPath().getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream out = new ByteArrayOutputStream(
                1 + 4 + providerBytes.length + 4 + keyPathBytes.length + 4 + 4 + rawPayload.length
        );
        out.write(FORMAT_VERSION_BYTE);
        writeLengthPrefixed(out, providerBytes);
        writeLengthPrefixed(out, keyPathBytes);
        writeIntBigEndian(out, keyVersion);
        writeLengthPrefixed(out, rawPayload);

        return PREFIX_V1 + Base64.getUrlEncoder().withoutPadding().encodeToString(out.toByteArray());
    }

    /**
     * 解析並嚴格驗證 {@code kms:v1:<Base64Url>} 標準密文字串。
     *
     * @param encoded 標準密文字串
     * @return 解析後之 {@link KmsCiphertextEnvelope}
     * @throws InvalidKmsArgumentException   當輸入為 {@code null} 或空字串時拋出
     * @throws IntegrityCheckFailedException 當格式前綴錯誤、Base64 毀損、截斷或竄改時拋出
     */
    public static KmsCiphertextEnvelope parse(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        String trimmed = encoded.trim();
        if (!trimmed.startsWith(PREFIX_V1) || trimmed.length() <= PREFIX_V1.length()) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: missing or invalid 'kms:v1:' prefix");
        }
        String b64Part = trimmed.substring(PREFIX_V1.length());
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(b64Part);
        } catch (IllegalArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: invalid Base64Url encoding", ex);
        }

        if (decoded.length < 18 || decoded.length > MAX_ENVELOPE_DECODED_BYTES) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: unexpected payload length");
        }

        ByteBuffer buffer = ByteBuffer.wrap(decoded);
        byte versionByte = buffer.get();
        if (versionByte != FORMAT_VERSION_BYTE) {
            throw new IntegrityCheckFailedException("Unsupported ciphertext envelope binary version");
        }

        String providerId = new String(readLengthPrefixed(buffer, 64), StandardCharsets.UTF_8);
        String keyPath = new String(readLengthPrefixed(buffer, 512), StandardCharsets.UTF_8);
        if (buffer.remaining() < 4) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: truncated keyVersion");
        }
        int keyVersion = buffer.getInt();
        byte[] payload = readLengthPrefixed(buffer, MAX_ENVELOPE_DECODED_BYTES);

        if (buffer.hasRemaining()) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: unexpected trailing bytes");
        }
        if (providerId.isBlank() || keyVersion < 1 || payload.length == 0) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: invalid header metadata");
        }

        KeyRef parsedRef;
        try {
            parsedRef = KeyRef.parse(keyPath).withoutVersion();
        } catch (InvalidKmsArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: invalid keyRef", ex);
        }

        return new KmsCiphertextEnvelope(providerId, parsedRef, keyVersion, payload);
    }

    /**
     * 取得底層引擎識別名稱。
     *
     * @return 引擎識別名稱
     */
    public String providerId() {
        return providerId;
    }

    /**
     * 取得邏輯金鑰路徑（不含版本段）。
     *
     * @return {@link KeyRef}
     */
    public KeyRef keyRef() {
        return keyRef;
    }

    /**
     * 取得加密時使用之金鑰版本號。
     *
     * @return 金鑰版本號
     */
    public int keyVersion() {
        return keyVersion;
    }

    /**
     * 取得底層引擎原始密文負載之防禦性複本。
     *
     * @return 原始密文負載位元組複本
     */
    public byte[] rawPayloadCopy() {
        return Arrays.copyOf(rawPayload, rawPayload.length);
    }

    private static void writeLengthPrefixed(ByteArrayOutputStream out, byte[] data) {
        writeIntBigEndian(out, data.length);
        out.write(data, 0, data.length);
    }

    private static void writeIntBigEndian(ByteArrayOutputStream out, int value) {
        out.write((value >>> 24) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static byte[] readLengthPrefixed(ByteBuffer buffer, int maxAllowed) {
        if (buffer.remaining() < 4) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: truncated length header");
        }
        int len = buffer.getInt();
        if (len <= 0 || len > maxAllowed || len > buffer.remaining()) {
            throw new IntegrityCheckFailedException("Malformed ciphertext envelope: invalid segment length");
        }
        byte[] bytes = new byte[len];
        buffer.get(bytes);
        return bytes;
    }
}
