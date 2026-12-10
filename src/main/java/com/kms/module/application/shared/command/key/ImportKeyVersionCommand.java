package com.kms.module.application.shared.command.key;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 匯入外部自有金鑰材料（BYOK — Bring Your Own Key）之命令物件（CQRS Command）。
 *
 * <p>命令執行結束後（無論成功或失敗），應用層服務將自動對 {@code rawMaterial} 執行記憶體清零。
 *
 * @param keyRef        邏輯金鑰路徑（不可帶有版本號）
 * @param spec          金鑰規格（用途、演算法與保護等級）
 * @param rawMaterial   原始外部金鑰材料（對稱／HMAC 為原始位元組，非對稱則為 PKCS#8 DER 私鑰）
 * @param allowRotation 匯入後是否允許後續透過輪換產生新版本
 */
public record ImportKeyVersionCommand(
        KeyRef keyRef,
        KeySpec spec,
        SecretBytes rawMaterial,
        boolean allowRotation
) {

    /**
     * 建構期驗證必要欄位與金鑰材料長度。
     */
    public ImportKeyVersionCommand {
        if (keyRef == null) {
            throw new InvalidKmsArgumentException("keyRef must not be null");
        }
        if (keyRef.hasVersion()) {
            throw new InvalidKmsArgumentException("importKeyVersion keyRef must not contain a version segment");
        }
        if (spec == null) {
            throw new InvalidKmsArgumentException("spec must not be null");
        }
        if (rawMaterial == null || rawMaterial.isZeroized() || rawMaterial.length() == 0) {
            throw new InvalidKmsArgumentException("rawMaterial must be non-null, non-empty, and not zeroized");
        }
        int expectedBytes = spec.algorithm().symmetricKeyBytes();
        if (expectedBytes > 0 && rawMaterial.length() != expectedBytes) {
            throw new InvalidKmsArgumentException(
                    "Invalid rawMaterial length for " + spec.algorithm()
                            + ": expected " + expectedBytes + " bytes but got " + rawMaterial.length()
            );
        }
    }
}
