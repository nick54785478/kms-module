package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * 信封加密（Envelope）與串流大檔標頭之純 Java 編解碼與 BoundAAD 建構器。
 *
 * <p>提供兩組廠商無關且受 AEAD 完整保護之二進位封裝格式：
 * <ul>
 *   <li>單筆信封密文：{@code kms:v1:<Base64Url>}（二進位首字節模式標記 {@code 0x02}，
 *       與模組 03 直接對稱模式 {@code 0x01} 嚴格隔離）。</li>
 *   <li>大檔案串流標頭：魔數 {@code KMSS} + 版本 {@code 0x01} + 自描述標頭位元組，
 *       後續直接銜接分塊串流 AEAD 密文。</li>
 * </ul>
 * 兩種模式皆透過 {@link #buildBoundAad(byte[], String, AadContext)} 將完整標頭位元組與
 * 呼叫端 {@link AadContext} 共同綁入內層 AEAD 認證標籤，杜絕標頭篡改與跨紀錄密文替換。
 */
public final class KmsEnvelopeCodec {

    /**
     * 單筆信封密文標準前綴（與模組 03 統一採 {@code kms:v1:}）。
     */
    public static final String PREFIX_V1 = "kms:v1:";

    /**
     * 單筆信封加密密文之二進位模式標記位元組（{@code 0x02}）。
     *
     * <p>置於 {@code kms:v1:<Base64Url>} 解碼後之第 1 個位元組，用於與模組 03 直接對稱加密
     * 模式（{@code 0x01}）嚴格區隔，防止兩種密文格式遭混用或誤判。
     */
    private static final byte MODE_ENVELOPE_BYTE = 0x02;

    /**
     * 大檔案串流加密檔頭之 4-byte 魔數簽章（ASCII 字元 {@code "KMSS"}，即 KMS Stream）。
     *
     * <p>寫入於串流密文最開頭（Offset 0～3），供 {@link #readStreamHeader(InputStream)} 快速辨識
     * 來源是否為合法之本系統串流密文，若不符則立即拒絕並拋出 {@link IntegrityCheckFailedException}。
     */
    private static final byte[] STREAM_MAGIC = new byte[]{'K', 'M', 'S', 'S'};

    /**
     * 大檔案串流加密檔頭之格式版本號（現行版本為 {@code 0x01}，置於魔數後第 5 個位元組）。
     *
     * <p>保留供未來串流標頭結構升級時進行向前相容與版本路由判斷；解析端遇到未知版本將直接拒收。
     */
    private static final byte STREAM_HEADER_VERSION = 0x01;

    /**
     * 單筆信封標頭、串流標頭與加密 DEK 欄位之最大允許位元組上限（{@code 64 KiB}）。
     *
     * <p>安全防禦護欄：防止惡意或損毀密文偽造超大長度前綴（例如 {@code Integer.MAX_VALUE}），
     * 導致解碼配置緩衝區時發生記憶體耗盡（OOM / DoS 攻擊）。
     */
    private static final int MAX_HEADER_BYTES = 64 * 1024;

    private KmsEnvelopeCodec() {
    }

    /**
     * 序列化單筆信封加密標頭位元組（作為內層 AEAD {@code BoundAAD} 之輸入）。
     *
     * @param providerId   底層引擎識別名稱
     * @param keyRef       邏輯金鑰路徑
     * @param keyVersion   KEK 版本號
     * @param encryptedDek 經 KEK 包裹之密文 DEK
     * @return 確定性標頭位元組
     */
    public static byte[] encodeSingleHeader(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            byte[] encryptedDek
    ) {
        validateCommonHeaderArgs(providerId, keyRef, keyVersion, encryptedDek);
        byte[] providerBytes = providerId.trim().getBytes(StandardCharsets.UTF_8);
        byte[] keyPathBytes = keyRef.canonicalKeyPath().getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream out = new ByteArrayOutputStream(
                16 + providerBytes.length + keyPathBytes.length + encryptedDek.length
        );
        writeLengthPrefixed(out, providerBytes);
        writeLengthPrefixed(out, keyPathBytes);
        writeIntBigEndian(out, keyVersion);
        writeLengthPrefixed(out, encryptedDek);
        return out.toByteArray();
    }

    /**
     * 將單筆信封標頭與本地 AES-GCM 密文負載封裝為 {@code kms:v1:<Base64Url>} 字串。
     *
     * @param headerBytes      經 {@link #encodeSingleHeader} 產出之標頭位元組
     * @param aeadCipherPayload 本地 AEAD 密文負載（{@code 12-byte nonce || ciphertext || 16-byte tag}）
     * @return 標準 {@code kms:v1:...} 密文字串
     */
    public static String encodeSingleRecord(byte[] headerBytes, byte[] aeadCipherPayload) {
        if (headerBytes == null || headerBytes.length == 0) {
            throw new InvalidKmsArgumentException("headerBytes must not be null or empty");
        }
        if (aeadCipherPayload == null || aeadCipherPayload.length < 28) {
            throw new InvalidKmsArgumentException("aeadCipherPayload is invalid");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(1 + 4 + headerBytes.length + aeadCipherPayload.length);
        out.write(MODE_ENVELOPE_BYTE);
        writeIntBigEndian(out, headerBytes.length);
        out.write(headerBytes, 0, headerBytes.length);
        out.write(aeadCipherPayload, 0, aeadCipherPayload.length);
        return PREFIX_V1 + Base64.getUrlEncoder().withoutPadding().encodeToString(out.toByteArray());
    }

    /**
     * 解析並驗證單筆信封加密密文字串（{@code kms:v1:...}）。
     *
     * @param encoded 標準信封密文字串
     * @return 解析結果 {@link ParsedSingleEnvelope}
     * @throws InvalidKmsArgumentException   當輸入為空時拋出
     * @throws IntegrityCheckFailedException 當格式非信封模式、Base64 毀損或截斷時拋出
     */
    public static ParsedSingleEnvelope parseSingleRecord(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            throw new InvalidKmsArgumentException("encodedCiphertext must not be null or blank");
        }
        String trimmed = encoded.trim();
        if (!trimmed.startsWith(PREFIX_V1) || trimmed.length() <= PREFIX_V1.length()) {
            throw new IntegrityCheckFailedException("Malformed envelope ciphertext: missing 'kms:v1:' prefix");
        }
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(trimmed.substring(PREFIX_V1.length()));
        } catch (IllegalArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed envelope ciphertext: invalid Base64Url encoding", ex);
        }
        if (decoded.length < 1 + 4 + 16 + 28) {
            throw new IntegrityCheckFailedException("Malformed envelope ciphertext: truncated payload");
        }

        ByteBuffer outer = ByteBuffer.wrap(decoded);
        byte modeByte = outer.get();
        if (modeByte != MODE_ENVELOPE_BYTE) {
            throw new IntegrityCheckFailedException("Ciphertext is not in KMS envelope format");
        }
        int headerLen = outer.getInt();
        if (headerLen <= 0 || headerLen > MAX_HEADER_BYTES || headerLen >= outer.remaining()) {
            throw new IntegrityCheckFailedException("Malformed envelope ciphertext: invalid header length");
        }
        byte[] headerBytes = new byte[headerLen];
        outer.get(headerBytes);

        int payloadLen = outer.remaining();
        if (payloadLen < 28) {
            throw new IntegrityCheckFailedException("Malformed envelope ciphertext: truncated AEAD payload");
        }
        byte[] payloadBytes = new byte[payloadLen];
        outer.get(payloadBytes);

        ByteBuffer hdr = ByteBuffer.wrap(headerBytes);
        String providerId = new String(readLengthPrefixed(hdr, 64), StandardCharsets.UTF_8);
        String keyPath = new String(readLengthPrefixed(hdr, 512), StandardCharsets.UTF_8);
        if (hdr.remaining() < 4) {
            throw new IntegrityCheckFailedException("Malformed envelope header: truncated keyVersion");
        }
        int keyVersion = hdr.getInt();
        byte[] encryptedDek = readLengthPrefixed(hdr, MAX_HEADER_BYTES);
        if (hdr.hasRemaining() || providerId.isBlank() || keyVersion < 1 || encryptedDek.length == 0) {
            throw new IntegrityCheckFailedException("Malformed envelope header metadata");
        }
        KeyRef keyRef;
        try {
            keyRef = KeyRef.parse(keyPath).withoutVersion();
        } catch (InvalidKmsArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed envelope header: invalid keyRef", ex);
        }
        return new ParsedSingleEnvelope(providerId, keyRef, keyVersion, encryptedDek, headerBytes, payloadBytes);
    }

    /**
     * 序列化大檔案串流加密標頭位元組。
     *
     * @param providerId     底層引擎識別名稱
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     KEK 版本號
     * @param chunkSizeBytes 串流分塊大小（位元組）
     * @param encryptedDek   經 KEK 包裹之專屬一次性密文 DEK
     * @return 確定性串流標頭位元組
     */
    public static byte[] encodeStreamHeader(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            int chunkSizeBytes,
            byte[] encryptedDek
    ) {
        validateCommonHeaderArgs(providerId, keyRef, keyVersion, encryptedDek);
        if (chunkSizeBytes < 4096) {
            throw new InvalidKmsArgumentException("chunkSizeBytes must be >= 4096");
        }
        byte[] providerBytes = providerId.trim().getBytes(StandardCharsets.UTF_8);
        byte[] keyPathBytes = keyRef.canonicalKeyPath().getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream out = new ByteArrayOutputStream(
                20 + providerBytes.length + keyPathBytes.length + encryptedDek.length
        );
        writeLengthPrefixed(out, providerBytes);
        writeLengthPrefixed(out, keyPathBytes);
        writeIntBigEndian(out, keyVersion);
        writeIntBigEndian(out, chunkSizeBytes);
        writeLengthPrefixed(out, encryptedDek);
        return out.toByteArray();
    }

    /**
     * 將大檔案串流魔數、版本與標頭寫入目標輸出串流。
     *
     * @param destination 目標輸出串流
     * @param headerBytes 經 {@link #encodeStreamHeader} 產出之標頭位元組
     * @throws IOException 當寫入串流發生 I/O 失敗時拋出
     */
    public static void writeStreamHeader(OutputStream destination, byte[] headerBytes) throws IOException {
        destination.write(STREAM_MAGIC);
        destination.write(STREAM_HEADER_VERSION);
        destination.write(ByteBuffer.allocate(4).putInt(headerBytes.length).array());
        destination.write(headerBytes);
    }

    /**
     * 自輸入串流讀取並驗證大檔案串流標頭。
     *
     * @param source 密文輸入串流
     * @return 解析後之 {@link ParsedStreamHeader}
     * @throws IOException                   當底層 I/O 讀取錯誤時拋出
     * @throws IntegrityCheckFailedException 當魔數不符、版本錯誤或標頭截斷損毀時拋出
     */
    public static ParsedStreamHeader readStreamHeader(InputStream source) throws IOException {
        byte[] prefix = readExactBytes(source, 9);
        for (int i = 0; i < STREAM_MAGIC.length; i++) {
            if (prefix[i] != STREAM_MAGIC[i]) {
                throw new IntegrityCheckFailedException("Invalid KMS stream header magic bytes");
            }
        }
        if (prefix[4] != STREAM_HEADER_VERSION) {
            throw new IntegrityCheckFailedException("Unsupported KMS stream header version");
        }
        int headerLen = ByteBuffer.wrap(prefix, 5, 4).getInt();
        if (headerLen <= 0 || headerLen > MAX_HEADER_BYTES) {
            throw new IntegrityCheckFailedException("Invalid KMS stream header length");
        }
        byte[] headerBytes = readExactBytes(source, headerLen);

        ByteBuffer hdr = ByteBuffer.wrap(headerBytes);
        String providerId = new String(readLengthPrefixed(hdr, 64), StandardCharsets.UTF_8);
        String keyPath = new String(readLengthPrefixed(hdr, 512), StandardCharsets.UTF_8);
        if (hdr.remaining() < 8) {
            throw new IntegrityCheckFailedException("Malformed KMS stream header: truncated metadata");
        }
        int keyVersion = hdr.getInt();
        int chunkSizeBytes = hdr.getInt();
        byte[] encryptedDek = readLengthPrefixed(hdr, MAX_HEADER_BYTES);
        if (hdr.hasRemaining() || providerId.isBlank() || keyVersion < 1
                || chunkSizeBytes < 4096 || encryptedDek.length == 0) {
            throw new IntegrityCheckFailedException("Malformed KMS stream header metadata");
        }
        KeyRef keyRef;
        try {
            keyRef = KeyRef.parse(keyPath).withoutVersion();
        } catch (InvalidKmsArgumentException ex) {
            throw new IntegrityCheckFailedException("Malformed KMS stream header: invalid keyRef", ex);
        }
        return new ParsedStreamHeader(providerId, keyRef, keyVersion, chunkSizeBytes, encryptedDek, headerBytes);
    }

    /**
     * 建構內層 AEAD 使用之 BoundAAD（完整標頭位元組 ＋ 確定性 {@link AadContext}），
     * 確保即使兩筆紀錄共用同一把快取 DEK，亦徹底隔絕標頭竄改與跨紀錄密文替換。
     *
     * @param headerBytes      單筆信封或串流之完整標頭位元組
     * @param canonicalKeyPath 正規化邏輯金鑰路徑
     * @param userAad          呼叫端傳入之業務 AAD 上下文
     * @return BoundAAD 位元組陣列
     */
    public static byte[] buildBoundAad(byte[] headerBytes, String canonicalKeyPath, AadContext userAad) {
        AadContext effectiveAad = (userAad == null) ? AadContext.empty() : userAad;
        byte[] userAadBytes = effectiveAad.toCanonicalBytes(canonicalKeyPath);
        ByteArrayOutputStream out = new ByteArrayOutputStream(8 + headerBytes.length + userAadBytes.length);
        writeLengthPrefixed(out, headerBytes);
        writeLengthPrefixed(out, userAadBytes);
        return out.toByteArray();
    }

    /**
     * 解析後之單筆信封加密結構載體。
     *
     * @param providerId        底層引擎識別名稱
     * @param keyRef            邏輯金鑰路徑
     * @param keyVersion        KEK 版本號
     * @param encryptedDek      經 KEK 包裹之密文 DEK
     * @param headerBytes       原始標頭位元組（供重建 BoundAAD 驗章）
     * @param aeadCipherPayload 內層 AEAD 密文負載
     */
    public record ParsedSingleEnvelope(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            byte[] encryptedDek,
            byte[] headerBytes,
            byte[] aeadCipherPayload
    ) {

        /**
         * 建構期防禦性複製位元組陣列。
         */
        public ParsedSingleEnvelope {
            encryptedDek = Arrays.copyOf(encryptedDek, encryptedDek.length);
            headerBytes = Arrays.copyOf(headerBytes, headerBytes.length);
            aeadCipherPayload = Arrays.copyOf(aeadCipherPayload, aeadCipherPayload.length);
        }
    }

    /**
     * 解析後之大檔案串流加密標頭結構載體。
     *
     * @param providerId     底層引擎識別名稱
     * @param keyRef         邏輯金鑰路徑
     * @param keyVersion     KEK 版本號
     * @param chunkSizeBytes 串流分塊大小
     * @param encryptedDek   經 KEK 包裹之專屬密文 DEK
     * @param headerBytes    原始標頭位元組（供重建 BoundAAD 驗章）
     */
    public record ParsedStreamHeader(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            int chunkSizeBytes,
            byte[] encryptedDek,
            byte[] headerBytes
    ) {

        /**
         * 建構期防禦性複製位元組陣列。
         */
        public ParsedStreamHeader {
            encryptedDek = Arrays.copyOf(encryptedDek, encryptedDek.length);
            headerBytes = Arrays.copyOf(headerBytes, headerBytes.length);
        }
    }

    private static void validateCommonHeaderArgs(
            String providerId,
            KeyRef keyRef,
            int keyVersion,
            byte[] encryptedDek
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
        if (encryptedDek == null || encryptedDek.length == 0) {
            throw new InvalidKmsArgumentException("encryptedDek must not be null or empty");
        }
    }

    private static byte[] readExactBytes(InputStream source, int length) throws IOException {
        byte[] buf = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = source.read(buf, offset, length - offset);
            if (read < 0) {
                throw new IntegrityCheckFailedException("Truncated KMS stream header", new EOFException());
            }
            offset += read;
        }
        return buf;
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
            throw new IntegrityCheckFailedException("Malformed KMS envelope header: truncated length");
        }
        int len = buffer.getInt();
        if (len <= 0 || len > maxAllowed || len > buffer.remaining()) {
            throw new IntegrityCheckFailedException("Malformed KMS envelope header: invalid segment length");
        }
        byte[] bytes = new byte[len];
        buffer.get(bytes);
        return bytes;
    }
}
