package com.kms.module.application.port.out.asymmetric;

import com.kms.module.application.shared.security.KeyAlgorithm;

/**
 * JVM 本地數位簽章驗證器 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>隔離 JDK {@code java.security.Signature} 實作細節，於本地記憶體直接驗證
 * {@code ED25519}、{@code EC_P256_SHA256} 與 {@code RSA_PSS_2048_SHA256} 簽章。
 */
public interface LocalSignatureVerifierPort {

    /**
     * 查詢此本地驗證器是否支援指定演算法與預雜湊模式之本地驗章。
     *
     * @param algorithm 簽章演算法
     * @param prehashed 是否為預雜湊模式
     * @return 若可於本地驗章回傳 {@code true}
     */
    boolean supportsLocalVerify(KeyAlgorithm algorithm, boolean prehashed);

    /**
     * 使用標準 X.509 DER 公鑰於本地驗證簽章。
     *
     * @param publicKeyDer 標準 X.509 SPKI DER 公鑰位元組
     * @param algorithm    簽章演算法
     * @param data         待驗證原始資料或摘要
     * @param signature    待驗證簽章位元組
     * @param prehashed    是否為預雜湊模式
     * @return 驗章通過回傳 {@code true}，遭竄改或不符回傳 {@code false}
     */
    boolean verify(byte[] publicKeyDer, KeyAlgorithm algorithm, byte[] data, byte[] signature, boolean prehashed);
}
