package com.kms.module.application.shared.dto.barrier;

import com.kms.module.application.shared.security.SecretBytes;
import java.util.List;

/**
 * 保險箱初始化完成結果 DTO（純資料載體）。
 *
 * <p>解封分片與初始 Root Token 僅於初始化時一次性回傳，呼叫端應妥善分派保管並於使用後清零。
 *
 * @param status           初始化後之保險箱狀態（通常為 {@link BarrierStatus#SEALED}）
 * @param unsealShares     一次性產出之解封分片清單
 * @param initialRootToken 一次性產出之初始 Root Token
 */
public record BarrierInitializedResult(
        BarrierStatus status,
        List<SecretBytes> unsealShares,
        SecretBytes initialRootToken
) {
}
