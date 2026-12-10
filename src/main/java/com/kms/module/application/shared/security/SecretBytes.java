package com.kms.module.application.shared.security;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * 敏感位元組安全基元（Security Primitive / Technical Value Object）。
 *
 * <p>在 KMS 模組中，所有明文資料、DEK、解封分片（Unseal Share）與初始 Root Token
 * 皆必須透過本容器傳遞，禁止直接使用一般 {@link String}，以避免記憶體無法主動清零
 * 或在日誌輸出時意外洩漏機密。
 *
 * <p>核心安全保證：
 * <ul>
 *   <li>防禦性複製：建構時複製輸入陣列，避免外部持有參考修改內部資料。</li>
 *   <li>主動記憶體抹除：透過 {@link #zeroize()} 或 {@code try-with-resources} 將底層陣列全數覆寫為 {@code 0x00}。</li>
 *   <li>防日誌洩漏：{@link #toString()} 恆回傳 {@code "[REDACTED]"}。</li>
 * </ul>
 */
public final class SecretBytes implements AutoCloseable {

    private static final String REDACTED_TEXT = "[REDACTED]";

    private final byte[] data;
    private final AtomicBoolean zeroized = new AtomicBoolean(false);

    private SecretBytes(byte[] data) {
        this.data = data;
    }

    /**
     * 從原始位元組陣列建立 {@link SecretBytes}（會進行防禦性複製）。
     *
     * @param raw 原始敏感位元組陣列，不可為 {@code null}
     * @return 新建之 {@link SecretBytes} 實例
     */
    public static SecretBytes fromBytes(byte[] raw) {
        Objects.requireNonNull(raw, "raw bytes must not be null");
        return new SecretBytes(Arrays.copyOf(raw, raw.length));
    }

    /**
     * 從 UTF-8 字串建立 {@link SecretBytes}（主要用於接收入口傳入的分片或憑證字串）。
     *
     * @param utf8Text UTF-8 編碼的敏感字串，不可為 {@code null}
     * @return 新建之 {@link SecretBytes} 實例
     */
    public static SecretBytes fromUtf8(String utf8Text) {
        Objects.requireNonNull(utf8Text, "utf8Text must not be null");
        return new SecretBytes(utf8Text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 取得敏感位元組長度。
     *
     * @return 位元組長度
     * @throws IllegalStateException 若容器已被清零
     */
    public int length() {
        ensureNotZeroized();
        return data.length;
    }

    /**
     * 檢查此容器是否已完成記憶體清零。
     *
     * @return 若已清零回傳 {@code true}，否則回傳 {@code false}
     */
    public boolean isZeroized() {
        return zeroized.get();
    }

    /**
     * 在受控的回調作用域內提供唯讀副本存取，並在作用域結束後自動清零該次副本。
     *
     * @param consumer 處理敏感位元組的回調函式，不可為 {@code null}
     * @param <T>      回傳結果型別
     * @return 回調函式的執行結果
     * @throws IllegalStateException 若容器已被清零
     */
    public <T> T expose(Function<byte[], T> consumer) {
        Objects.requireNonNull(consumer, "consumer must not be null");
        ensureNotZeroized();
        byte[] view = Arrays.copyOf(data, data.length);
        try {
            return consumer.apply(view);
        } finally {
            Arrays.fill(view, (byte) 0);
        }
    }

    /**
     * 複製並回傳原始位元組陣列（呼叫端須自行負責使用完畢後清零該陣列）。
     *
     * @return 新複製的敏感位元組陣列
     * @throws IllegalStateException 若容器已被清零
     */
    public byte[] copyOut() {
        ensureNotZeroized();
        return Arrays.copyOf(data, data.length);
    }

    /**
     * 主動將底層位元組陣列全數覆寫為 {@code 0x00} 並標記為已清零。
     * 此操作具備冪等性，重複呼叫不會拋出例外。
     */
    public void zeroize() {
        if (zeroized.compareAndSet(false, true)) {
            Arrays.fill(data, (byte) 0);
        }
    }

    /**
     * 實作 {@link AutoCloseable}，支援 {@code try-with-resources} 自動清零記憶體。
     */
    @Override
    public void close() {
        zeroize();
    }

    /**
     * 覆寫字串表示法，恆回傳 {@code "[REDACTED]"} 以防止日誌或除錯器洩漏敏感內容。
     *
     * @return 固定脫敏字串 {@code "[REDACTED]"}
     */
    @Override
    public String toString() {
        return REDACTED_TEXT;
    }

    private void ensureNotZeroized() {
        if (zeroized.get()) {
            throw new IllegalStateException("SecretBytes has already been zeroized");
        }
    }
}
