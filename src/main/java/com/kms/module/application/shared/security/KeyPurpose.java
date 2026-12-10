package com.kms.module.application.shared.security;

/**
 * 金鑰密碼學用途列舉（對標 Google Cloud KMS Purpose-Driven 原則）。
 *
 * <p>每把邏輯金鑰在建立當下即鎖定用途，嚴禁單一金鑰混用於不同密碼學操作。
 */
public enum KeyPurpose {

    /**
     * 對稱加解密、信封 DEK 包裹與無明文 Rewrap。
     */
    ENCRYPT_DECRYPT,

    /**
     * 非對稱數位簽章、本地驗章與公鑰匯出。
     */
    ASYMMETRIC_SIGN,

    /**
     * 非對稱解密與公鑰匯出。
     */
    ASYMMETRIC_DECRYPT,

    /**
     * 訊息驗證碼（HMAC）計算與常數時間驗證。
     */
    MAC
}
