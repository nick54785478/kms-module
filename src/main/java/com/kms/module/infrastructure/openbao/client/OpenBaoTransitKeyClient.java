package com.kms.module.infrastructure.openbao.client;

import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Optional;

/**
 * OpenBao Transit 金鑰生命週期 API（{@code /v1/{mount}/keys/*}）技術客戶端介面。
 */
public interface OpenBaoTransitKeyClient {

    /**
     * 呼叫 OpenBao {@code POST /v1/{mount}/keys/:name} 建立金鑰。
     *
     * @param keyRef          邏輯金鑰路徑
     * @param spec            金鑰規格
     * @param deletionAllowed 是否允許刪除
     * @return 建立後之完整金鑰載體
     */
    KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed);

    /**
     * 呼叫 OpenBao {@code GET /v1/{mount}/keys/:name} 查詢金鑰中繼資料。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 若存在回傳金鑰載體
     */
    Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef);

    /**
     * 呼叫 OpenBao {@code LIST /v1/{mount}/keys} 列出金鑰路徑清單。
     *
     * @param prefixFilter 路徑前綴過濾字串（可為 {@code null}）
     * @return 金鑰路徑清單載體
     */
    KeyProviderListGottenResult listKeys(String prefixFilter);

    /**
     * 呼叫 OpenBao {@code POST /v1/{mount}/keys/:name/rotate} 輪換金鑰版本。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 輪換後之完整金鑰載體
     */
    KeyProviderMaterialResult rotateKey(KeyRef keyRef);

    /**
     * 呼叫 OpenBao {@code POST /v1/{mount}/keys/:name/config} 調整版本門檻與刪除保護。
     *
     * @param keyRef               邏輯金鑰路徑
     * @param minDecryptionVersion 最低允許解密版本
     * @param minEncryptionVersion 最低允許加密版本
     * @param deletionAllowed      是否允許刪除
     * @return 更新後之完整金鑰載體
     */
    KeyProviderMaterialResult updateKeyConfig(
            KeyRef keyRef,
            Integer minDecryptionVersion,
            Integer minEncryptionVersion,
            Boolean deletionAllowed
    );

    /**
     * 呼叫 OpenBao {@code POST /v1/{mount}/keys/:name/trim} 裁剪舊版本材料。
     *
     * @param keyRef              邏輯金鑰路徑
     * @param minAvailableVersion 最低保留版本號
     * @return 裁剪後之完整金鑰載體
     */
    KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion);

    /**
     * 呼叫 OpenBao {@code DELETE /v1/{mount}/keys/:name} 徹底刪除金鑰。
     *
     * @param keyRef 邏輯金鑰路徑
     */
    void purgeKey(KeyRef keyRef);

    /**
     * 執行 OpenBao BYOK 匯入流程（取得 Wrapping Public Key → RSA-OAEP + AES-KWP 包裹 → 上傳匯入）。
     *
     * @param keyRef        邏輯金鑰路徑
     * @param spec          金鑰規格
     * @param rawMaterial   外部原始金鑰材料
     * @param allowRotation 是否允許後續輪換
     * @return 匯入後之完整金鑰載體
     */
    KeyProviderMaterialResult importKeyVersion(
            KeyRef keyRef,
            KeySpec spec,
            SecretBytes rawMaterial,
            boolean allowRotation
    );
}
