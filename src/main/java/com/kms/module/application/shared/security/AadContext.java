package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * AEAD 額外認證資料上下文（Additional Authenticated Data, AAD）安全基元。
 *
 * <p>用於將密文與業務紀錄身分（例如 {@code tenantId}、{@code userId}、{@code tableColumn}）
 * 進行密碼學綁定，防止密文被搬移至其他資料列解密（Confused Deputy / Ciphertext Substitution 攻擊）。
 * 本類別固定採鍵名按字典序排序且含長度前綴的確定性位元組序列化格式，確保跨版本與跨後端引擎 100% 一致。
 */
public final class AadContext {

    private static final AadContext EMPTY = new AadContext(Map.of());

    private final Map<String, String> attributes;

    private AadContext(Map<String, String> attributes) {
        this.attributes = attributes;
    }

    /**
     * 取得空的 AAD 上下文（僅綁定 {@code keyRef}，不含額外業務欄位）。
     *
     * @return 空的 {@link AadContext}
     */
    public static AadContext empty() {
        return EMPTY;
    }

    /**
     * 建立單一鍵值對之 AAD 上下文。
     *
     * @param key   欄位名稱（不可為 {@code null} 或空白）
     * @param value 欄位值（不可為 {@code null}）
     * @return {@link AadContext}
     */
    public static AadContext of(String key, String value) {
        return of(Map.of(
                requireValidKey(key),
                requireValidValue(value)
        ));
    }

    /**
     * 由鍵值對 {@link Map} 建立不可變且確定性排序之 AAD 上下文。
     *
     * @param raw 原始屬性集合（可為 {@code null} 或空集合）
     * @return {@link AadContext}
     */
    public static AadContext of(Map<String, String> raw) {
        if (raw == null || raw.isEmpty()) {
            return EMPTY;
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> entry : raw.entrySet()) {
            String k = requireValidKey(entry.getKey());
            String v = requireValidValue(entry.getValue());
            sorted.put(k, v);
        }
        return new AadContext(Collections.unmodifiableMap(sorted));
    }

    /**
     * 取得不可變且按字典序排序之屬性集合。
     *
     * @return AAD 屬性集合
     */
    public Map<String, String> attributes() {
        return attributes;
    }

    /**
     * 檢查是否未含任何額外業務屬性。
     *
     * @return 若為空回傳 {@code true}
     */
    public boolean isEmpty() {
        return attributes.isEmpty();
    }

    /**
     * 將指定之邏輯金鑰路徑與所有 AAD 屬性序列化為確定性、無歧義（長度前綴）位元組陣列。
     *
     * <p>格式：{@code len(keyRef) || utf8(keyRef) || count || [len(k) || utf8(k) || len(v) || utf8(v)]...}
     *
     * @param canonicalKeyPath 正規化邏輯金鑰路徑（不可為 {@code null} 或空白）
     * @return 確定性 AAD 位元組陣列
     */
    public byte[] toCanonicalBytes(String canonicalKeyPath) {
        if (canonicalKeyPath == null || canonicalKeyPath.isBlank()) {
            throw new InvalidKmsArgumentException("canonicalKeyPath must not be null or blank");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        writeLengthPrefixedUtf8(out, canonicalKeyPath);
        writeIntBigEndian(out, attributes.size());
        for (Map.Entry<String, String> entry : attributes.entrySet()) {
            writeLengthPrefixedUtf8(out, entry.getKey());
            writeLengthPrefixedUtf8(out, entry.getValue());
        }
        return out.toByteArray();
    }

    /**
     * 產生供 OpenBao Transit {@code associated_data} 使用之標準 Base64 字串。
     *
     * @param canonicalKeyPath 正規化邏輯金鑰路徑
     * @return Base64 編碼之確定性 AAD
     */
    public String toBase64AssociatedData(String canonicalKeyPath) {
        return Base64.getEncoder().encodeToString(toCanonicalBytes(canonicalKeyPath));
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof AadContext that)) {
            return false;
        }
        return Objects.equals(attributes, that.attributes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(attributes);
    }

    @Override
    public String toString() {
        return "AadContext[size=" + attributes.size() + ", keys=" + attributes.keySet() + "]";
    }

    private static String requireValidKey(String key) {
        if (key == null || key.isBlank()) {
            throw new InvalidKmsArgumentException("AAD attribute key must not be null or blank");
        }
        return key;
    }

    private static String requireValidValue(String value) {
        if (value == null) {
            throw new InvalidKmsArgumentException("AAD attribute value must not be null");
        }
        return value;
    }

    private static void writeLengthPrefixedUtf8(ByteArrayOutputStream out, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        writeIntBigEndian(out, bytes.length);
        out.write(bytes, 0, bytes.length);
    }

    private static void writeIntBigEndian(ByteArrayOutputStream out, int value) {
        out.write((value >>> 24) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }
}
