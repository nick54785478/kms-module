package com.kms.module.application.shared.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.kms.module.application.shared.exception.IntegrityCheckFailedException;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * {@link AadContext} 與 {@link KmsCiphertextEnvelope} 安全基元測試。
 */
class AadAndEnvelopeTest {

    /**
     * Feature: AEAD 上下文確定性序列化 (AadContext)
     * Scenario: 不同插入順序的相同鍵值對產出完全一致的位元組，不同拆分邊界不產生碰撞
     *   Given 兩組鍵值相同但插入順序相反的 Map，以及易產生分隔符歧義的配對 (a=bc vs ab=c)
     *   When 呼叫 toCanonicalBytes("keys/orders-kek")
     *   Then 順序不同的兩組 Map 產出完全一致的位元組
     *   And 不同拆分邊界產出不同位元組，且不同 keyRef 亦產出不同位元組
     */
    @Test
    void shouldSerializeAadContextDeterministicallyAndWithoutAmbiguity() {
        Map<String, String> order1 = new LinkedHashMap<>();
        order1.put("tenant", "t01");
        order1.put("userId", "u99");

        Map<String, String> order2 = new LinkedHashMap<>();
        order2.put("userId", "u99");
        order2.put("tenant", "t01");

        byte[] bytes1 = AadContext.of(order1).toCanonicalBytes("keys/orders-kek");
        byte[] bytes2 = AadContext.of(order2).toCanonicalBytes("keys/orders-kek");
        assertThat(bytes1).isEqualTo(bytes2);

        byte[] otherKey = AadContext.of(order1).toCanonicalBytes("keys/billing-kek");
        assertThat(bytes1).isNotEqualTo(otherKey);

        byte[] splitA = AadContext.of("a", "bc").toCanonicalBytes("keys/orders-kek");
        byte[] splitB = AadContext.of("ab", "c").toCanonicalBytes("keys/orders-kek");
        assertThat(splitA).isNotEqualTo(splitB);
    }

    /**
     * Feature: 標準密文封裝編碼與防竄改解析 (KmsCiphertextEnvelope)
     * Scenario: 編碼輸出必以 kms:v1: 開頭，解析還原所有中繼欄位；任意竄改或截斷皆拋出 IntegrityCheckFailedException
     *   Given 一個包含 providerId、keyRef、keyVersion 與 rawPayload 的密文封裝
     *   When 執行 encode() 與 parse()，並測試修改字元、截斷與錯誤前綴
     *   Then 正常編解碼完整還原所有欄位且不直接暴露 vault:v1: 前綴
     *   And 任意竄改、截斷或錯誤前綴皆拋出 IntegrityCheckFailedException
     */
    @Test
    void shouldEncodeParseAndDetectTamperingInKmsCiphertextEnvelope() {
        byte[] rawVaultPayload = "vault:v2:abc123ciphertext==".getBytes(StandardCharsets.UTF_8);
        KmsCiphertextEnvelope envelope = KmsCiphertextEnvelope.create(
                "openbao",
                KeyRef.parse("keys/payment-kek"),
                2,
                rawVaultPayload
        );

        String encoded = envelope.encode();
        assertThat(encoded).startsWith("kms:v1:");
        assertThat(encoded).doesNotContain("vault:v2:");

        KmsCiphertextEnvelope parsed = KmsCiphertextEnvelope.parse(encoded);
        assertThat(parsed.providerId()).isEqualTo("openbao");
        assertThat(parsed.keyRef().canonicalKeyPath()).isEqualTo("keys/payment-kek");
        assertThat(parsed.keyVersion()).isEqualTo(2);
        assertThat(parsed.rawPayloadCopy()).isEqualTo(rawVaultPayload);

        assertThatThrownBy(() -> KmsCiphertextEnvelope.parse(""))
                .isInstanceOf(InvalidKmsArgumentException.class);
        assertThatThrownBy(() -> KmsCiphertextEnvelope.parse("vault:v1:raw"))
                .isInstanceOf(IntegrityCheckFailedException.class);
        assertThatThrownBy(() -> KmsCiphertextEnvelope.parse(encoded.substring(0, encoded.length() - 5)))
                .isInstanceOf(IntegrityCheckFailedException.class);
        assertThatThrownBy(() -> KmsCiphertextEnvelope.parse("kms:v1:!!!not-base64!!!"))
                .isInstanceOf(IntegrityCheckFailedException.class);
    }
}
