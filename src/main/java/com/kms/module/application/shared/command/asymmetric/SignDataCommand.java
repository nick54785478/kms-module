package com.kms.module.application.shared.command.asymmetric;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Arrays;

/**
 * 非對稱數位簽章命令物件（CQRS Command）。
 *
 * @param keyRef    簽章金鑰邏輯路徑（須為 {@code ASYMMETRIC_SIGN} 用途）
 * @param data      待簽章之原始資料或預先雜湊摘要（不可為 {@code null}）
 * @param prehashed 若為 {@code true} 表示 {@code data} 已為對應演算法之雜湊摘要（如 32-byte SHA-256）
 */
public record SignDataCommand(
        KeyRef keyRef,
        byte[] data,
        boolean prehashed
) {

    /**
     * 建構期驗證必要參數並對位元組陣列建立防禦性複本。
     *
     * @throws InvalidKmsArgumentException 當 {@code keyRef} 或 {@code data} 為 {@code null} 時拋出
     */
    public SignDataCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (data == null) {
            throw new InvalidKmsArgumentException("data must not be null");
        }
        data = Arrays.copyOf(data, data.length);
    }

    /**
     * 回傳待簽章位元組之防禦性複本。
     *
     * @return 資料位元組複本
     */
    @Override
    public byte[] data() {
        return Arrays.copyOf(data, data.length);
    }
}
