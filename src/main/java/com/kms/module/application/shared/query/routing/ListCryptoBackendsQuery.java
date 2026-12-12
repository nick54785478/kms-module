package com.kms.module.application.shared.query.routing;

import com.kms.module.application.shared.security.ProtectionLevel;

/**
 * 查詢已註冊多後端 KMS 引擎清單查詢物件（CQRS Query）。
 *
 * @param protectionLevelFilter 選填之保護等級過濾條件（{@code null} 表示回傳全部後端）
 */
public record ListCryptoBackendsQuery(ProtectionLevel protectionLevelFilter) {
}
