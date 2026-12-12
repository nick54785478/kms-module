package com.kms.module.application.shared.command.mac;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Arrays;

/**
 * 訊息驗證碼（HMAC）計算命令物件（CQRS Command）。
 *
 * @param keyRef HMAC 金鑰邏輯路徑（須為 {@code MAC} 用途；可選附帶版本號）
 * @param data   待計算 HMAC 之資料位元組（不可為 {@code null}）
 */
public record SignMacCommand(
        KeyRef keyRef,
        byte[] data
) {

    /**
     * 建構期驗證必要參數並建立資料位元組防禦性複本。
     *
     * @throws InvalidKmsArgumentException 當 {@code keyRef} 或 {@code data} 為 {@code null} 時拋出
     */
    public SignMacCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (data == null) {
            throw new InvalidKmsArgumentException("data must not be null");
        }
        data = Arrays.copyOf(data, data.length);
    }

    /**
     * 回傳資料位元組防禦性複本。
     *
     * @return 資料位元組複本
     */
    @Override
    public byte[] data() {
        return Arrays.copyOf(data, data.length);
    }
}
