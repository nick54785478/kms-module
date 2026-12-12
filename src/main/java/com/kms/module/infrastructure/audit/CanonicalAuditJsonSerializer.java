package com.kms.module.infrastructure.audit;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * 基於 Jackson 3 之確定性稽核事件序列化與 SHA-256 雜湊鏈計算器。
 *
 * <p>強制啟用 {@link MapperFeature#SORT_PROPERTIES_ALPHABETICALLY} 確保 JSON 欄位順序
 * 在跨 JVM 與跨重啟情境下 100% 一致，並以 {@code hex(SHA-256(prevHash + "|" + canonicalEventJson))}
 * 計算每筆稽核紀錄之防竄改雜湊值。
 */
public final class CanonicalAuditJsonSerializer {

    private static final JsonMapper CANONICAL_MAPPER = JsonMapper.builder()
            .configure(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY, true)
            .build();

    private CanonicalAuditJsonSerializer() {
    }

    /**
     * 將脫敏稽核事件序列化為確定性字母排序之單行 JSON 字串。
     *
     * @param event 白名單脫敏稽核事件
     * @return 確定性 JSON 字串
     */
    public static String toCanonicalEventJson(AuditEventRecord event) {
        Objects.requireNonNull(event, "event must not be null");
        return CANONICAL_MAPPER.writeValueAsString(event);
    }

    /**
     * 將完整雜湊鏈條目序列化為單行 JSONL 字串。
     *
     * @param entry 稽核雜湊鏈條目
     * @return 單行 JSONL 字串
     */
    public static String toJsonLine(AuditChainEntryRecord entry) {
        Objects.requireNonNull(entry, "entry must not be null");
        return CANONICAL_MAPPER.writeValueAsString(entry);
    }

    /**
     * 將單行 JSONL 字串反序列化回 {@link AuditChainEntryRecord}。
     *
     * @param jsonLine 單行 JSONL 文字
     * @return {@link AuditChainEntryRecord}
     */
    public static AuditChainEntryRecord fromJsonLine(String jsonLine) {
        Objects.requireNonNull(jsonLine, "jsonLine must not be null");
        return CANONICAL_MAPPER.readValue(jsonLine, AuditChainEntryRecord.class);
    }

    /**
     * 依標準雜湊鏈公式 {@code hex(SHA-256(prevHash + "|" + canonicalEventJson))} 計算條目雜湊值。
     *
     * @param prevHash 前一筆條目之雜湊值
     * @param event    脫敏稽核事件
     * @return 64 字元小寫十六進位 SHA-256 雜湊
     */
    public static String computeEntryHash(String prevHash, AuditEventRecord event) {
        Objects.requireNonNull(prevHash, "prevHash must not be null");
        String canonicalEventJson = toCanonicalEventJson(event);
        String payload = prevHash + "|" + canonicalEventJson;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(payload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashBytes);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JDK", ex);
        }
    }
}
