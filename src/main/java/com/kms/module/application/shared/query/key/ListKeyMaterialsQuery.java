package com.kms.module.application.shared.query.key;

/**
 * 列出金鑰清單之查詢物件（CQRS Query）。
 *
 * @param prefixFilter 選填之路徑前綴過濾條件（例如 {@code "projects/core/"} 或 {@code "keys/"}，為空則回傳全部）
 */
public record ListKeyMaterialsQuery(String prefixFilter) {

    /**
     * 建立無過濾條件之全量查詢物件。
     *
     * @return {@link ListKeyMaterialsQuery}
     */
    public static ListKeyMaterialsQuery all() {
        return new ListKeyMaterialsQuery(null);
    }
}
