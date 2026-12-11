package com.kms.module.application.port.out.key;

import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.SecretBytes;
import java.util.Optional;

/**
 * 金鑰生命週期底層驅動之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>隔離底層基礎設施技術（如 OpenBao Transit {@code /v1/transit/keys/*} 或測試用記憶體實作），
 * 嚴禁任何框架、ORM 或 HTTP 技術物件侵入方法簽章。
 */
public interface KeyLifecycleProviderPort {

    /**
     * 取得底層驅動識別名稱（例如 {@code openbao} 或 {@code in-memory}）。
     *
     * @return 提供者識別名稱
     */
    String providerId();

    /**
     * 建立新邏輯金鑰與初始版本。
     *
     * @param keyRef          邏輯金鑰路徑
     * @param spec            金鑰規格
     * @param deletionAllowed 是否允許日後刪除
     * @return 建立後之完整金鑰載體
     */
    KeyProviderMaterialResult createKey(KeyRef keyRef, KeySpec spec, boolean deletionAllowed);

    /**
     * 查詢單一邏輯金鑰中繼資料與版本資訊。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 若存在回傳金鑰載體，否則回傳 {@link Optional#empty()}
     */
    Optional<KeyProviderMaterialResult> getKey(KeyRef keyRef);

    /**
     * 列出符合選填前綴條件之邏輯金鑰路徑清單。
     *
     * @param prefixFilter 路徑前綴過濾字串（可為 {@code null}）
     * @return 金鑰路徑清單載體
     */
    KeyProviderListGottenResult listKeys(String prefixFilter);

    /**
     * 輪換金鑰產生新版本並切換最新主要版本。
     *
     * @param keyRef 邏輯金鑰路徑
     * @return 輪換後之完整金鑰載體
     */
    KeyProviderMaterialResult rotateKey(KeyRef keyRef);

    /**
     * 調整金鑰版本門檻與刪除保護組態。
     *
     * @param keyRef               邏輯金鑰路徑
     * @param minDecryptionVersion 最低允許解密版本（可為 {@code null}）
     * @param minEncryptionVersion 最低允許加密版本（可為 {@code null}）
     * @param deletionAllowed      是否允許刪除（可為 {@code null}）
     * @return 更新後之完整金鑰載體
     */
    KeyProviderMaterialResult updateKeyConfig(
            KeyRef keyRef,
            Integer minDecryptionVersion,
            Integer minEncryptionVersion,
            Boolean deletionAllowed
    );

    /**
     * 裁剪並永久抹除低於指定門檻之舊版本金鑰材料。
     *
     * @param keyRef              邏輯金鑰路徑
     * @param minAvailableVersion 最低保留版本號
     * @return 裁剪後之完整金鑰載體
     */
    KeyProviderMaterialResult trimOlderVersions(KeyRef keyRef, int minAvailableVersion);

    /**
     * 不可逆清除整把邏輯金鑰與全部版本材料。
     *
     * @param keyRef 邏輯金鑰路徑
     */
    void purgeKey(KeyRef keyRef);

    /**
     * 匯入外部自有金鑰材料（BYOK）。
     *
     * @param keyRef        邏輯金鑰路徑
     * @param spec          金鑰規格
     * @param rawMaterial   原始金鑰材料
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
