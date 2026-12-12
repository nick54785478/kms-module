package com.kms.module.infrastructure.crypto;

import com.kms.module.application.shared.security.KeyAlgorithm;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

/**
 * 基於 JDK 原生 JCA（{@link Signature}）之本地高速數位簽章驗證引擎。
 *
 * <p>支援 {@code ED25519}、{@code EC_P256_SHA256}（含 {@code prehashed=true} 之 {@code NONEwithECDSA}）
 * 與 {@code RSA_PSS_2048_SHA256}（SHA-256 + MGF1-SHA256 + 32-byte salt），於本地 JVM 零網路 RTT 完成驗章。
 */
public class JcaLocalSignatureVerifier {

    private static final PSSParameterSpec RSA_PSS_SHA256_SPEC = new PSSParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            32,
            1
    );

    /**
     * 檢查是否可於本地 JVM 驗證指定演算法與預雜湊模式。
     *
     * @param algorithm 簽章演算法
     * @param prehashed 是否為預雜湊摘要模式
     * @return 可於本地驗證回傳 {@code true}
     */
    public boolean supportsLocalVerify(KeyAlgorithm algorithm, boolean prehashed) {
        return switch (algorithm) {
            case ED25519 -> !prehashed;
            case EC_P256_SHA256 -> true;
            case RSA_PSS_2048_SHA256 -> !prehashed;
            default -> false;
        };
    }

    /**
     * 使用標準 X.509 DER 公鑰於本地驗證簽章。
     *
     * @param publicKeyDer 標準 X.509 SPKI DER 公鑰
     * @param algorithm    簽章演算法
     * @param data         原始資料或預雜湊摘要
     * @param signature    待驗證簽章位元組
     * @param prehashed    是否為預雜湊模式
     * @return 驗章通過回傳 {@code true}；簽章不符、格式損毀或遭竄改回傳 {@code false}
     */
    public boolean verify(
            byte[] publicKeyDer,
            KeyAlgorithm algorithm,
            byte[] data,
            byte[] signature,
            boolean prehashed
    ) {
        try {
            PublicKey publicKey = PublicKeyFormatNormalizer.toJcaPublicKey(publicKeyDer, algorithm);
            Signature verifier = createSignatureInstance(algorithm, prehashed);
            verifier.initVerify(publicKey);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            return false;
        }
    }

    private Signature createSignatureInstance(KeyAlgorithm algorithm, boolean prehashed) throws GeneralSecurityException {
        return switch (algorithm) {
            case ED25519 -> Signature.getInstance("Ed25519");
            case EC_P256_SHA256 -> Signature.getInstance(prehashed ? "NONEwithECDSA" : "SHA256withECDSA");
            case RSA_PSS_2048_SHA256 -> {
                Signature sig = Signature.getInstance("RSASSA-PSS");
                sig.setParameter(RSA_PSS_SHA256_SPEC);
                yield sig;
            }
            default -> throw new GeneralSecurityException("Unsupported signature verification algorithm: " + algorithm);
        };
    }
}
