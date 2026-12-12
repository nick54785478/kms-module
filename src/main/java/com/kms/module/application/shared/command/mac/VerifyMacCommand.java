package com.kms.module.application.shared.command.mac;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Arrays;

/**
 * 訊息驗證碼（HMAC）常數時間驗證命令物件（CQRS Command）。
 *
 * @param keyRef HMAC 金鑰邏輯路徑（建議附帶版本號以支援輪換期間驗證舊版 MAC）
 * @param data   原始資料位元組（不可為 {@code null}）
 * @param mac    待驗證之 HMAC 標籤位元組（不可為空）
 */
public record VerifyMacCommand(
        KeyRef keyRef,
        byte[] data,
        byte[] mac
) {

    /**
     * 建構期驗證必要參數並建立防禦性複本。
     *
     * @throws InvalidKmsArgumentException 當參數為空時拋出
     */
    public VerifyMacCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (data == null) {
            throw new InvalidKmsArgumentException("data must not be null");
        }
        if (mac == null || mac.length == 0) {
            throw new InvalidKmsArgumentException("mac must not be null or empty");
        }
        data = Arrays.copyOf(data, data.length);
        mac = Arrays.copyOf(mac, mac.length);
    }

    /**
     * 回傳待驗證資料防禦性複本。
     *
     * @return 資料位元組複本
     */
    @Override
    public byte[] data() {
        return Arrays.copyOf(data, data.length);
    }

    /**
     * 回傳 MAC 標籤防禦性複本。
     *
     * @return MAC 位元組複本
     */
    @Override
    public byte[] mac() {
        return Arrays.copyOf(mac, mac.length);
    }
}
