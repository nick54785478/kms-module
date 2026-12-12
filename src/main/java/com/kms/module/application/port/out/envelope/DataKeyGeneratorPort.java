package com.kms.module.application.port.out.envelope;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.SecretBytes;

/**
 * 底層資料金鑰（DEK）生成與解包 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 */
public interface DataKeyGeneratorPort {

    /**
     * 取得底層引擎識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 引擎識別名稱
     */
    String providerId();

    /**
     * 向底層引擎申請一把全新的 256-bit DEK（回傳明文 DEK 與經 KEK 包裹之密文 DEK）。
     *
     * @param keyRef 外層 KEK 邏輯金鑰路徑
     * @return {@link DataKeyGeneratedProviderResult}
     */
    DataKeyGeneratedProviderResult generateDataKey(KeyRef keyRef);

    /**
     * 向底層引擎請求以指定 KEK 解開密文 DEK 還原為明文 DEK。
     *
     * @param keyRef       外層 KEK 邏輯金鑰路徑
     * @param keyVersion   包裹時使用之 KEK 版本號
     * @param encryptedDek 經 KEK 包裹之密文 DEK
     * @return 明文 DEK 敏感位元組（呼叫端必於 {@code finally} 清零）
     */
    SecretBytes decryptDataKey(KeyRef keyRef, int keyVersion, byte[] encryptedDek);
}
