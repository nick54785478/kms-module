package com.kms.module.application.shared.security;

/**
 * 金鑰保護等級列舉（對標 Google Cloud KMS Protection Level）。
 */
public enum ProtectionLevel {

    /**
     * 軟體保護等級（OpenBao 標準 Transit Engine 或測試用記憶體引擎）。
     */
    SOFTWARE,

    /**
     * 硬體安全模組保護等級（HSM / PKCS#11 / SoftHSM2）。
     */
    HSM,

    /**
     * 外部獨立 KMS 代理保護等級（如 Google Cloud KMS 或遠端獨立 KMS 微服務）。
     */
    EXTERNAL
}
