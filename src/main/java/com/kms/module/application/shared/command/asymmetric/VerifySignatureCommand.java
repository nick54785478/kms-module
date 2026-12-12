package com.kms.module.application.shared.command.asymmetric;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Arrays;

/**
 * 非對稱數位簽章驗證命令物件（CQRS Command）。
 *
 * @param keyRef    驗證用金鑰邏輯路徑（建議附帶簽章版本號以直接命中本地公鑰快取）
 * @param data      原始資料或預雜湊摘要（不可為 {@code null}）
 * @param signature 待驗證之數位簽章位元組（不可為空）
 * @param prehashed 是否為預雜湊摘要模式
 */
public record VerifySignatureCommand(
        KeyRef keyRef,
        byte[] data,
        byte[] signature,
        boolean prehashed
) {

    /**
     * 建構期驗證必要參數並建立防禦性複本。
     *
     * @throws InvalidKmsArgumentException 當參數為 {@code null} 或簽章為空時拋出
     */
    public VerifySignatureCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (data == null) {
            throw new InvalidKmsArgumentException("data must not be null");
        }
        if (signature == null || signature.length == 0) {
            throw new InvalidKmsArgumentException("signature must not be null or empty");
        }
        data = Arrays.copyOf(data, data.length);
        signature = Arrays.copyOf(signature, signature.length);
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
     * 回傳數位簽章防禦性複本。
     *
     * @return 簽章位元組複本
     */
    @Override
    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
