package com.kms.module.application.shared.query.barrier;

/**
 * 查詢金鑰保險箱目前狀態之查詢物件（CQRS Query）。
 */
public record GetBarrierStatusQuery() {

    /**
     * 建立預設的保險箱狀態查詢物件。
     *
     * @return {@link GetBarrierStatusQuery} 實例
     */
    public static GetBarrierStatusQuery current() {
        return new GetBarrierStatusQuery();
    }
}
