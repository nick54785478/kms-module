package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import java.util.List;
import java.util.Objects;

/**
 * 金鑰生命週期應用層結果組裝器（Assembler）。
 *
 * <p>集中負責將 {@code KeyLifecycleProviderPort} 回傳之底層載體轉換為對外 Command Result DTO
 * 與 CQRS Query View Projection。
 */
public class KeyLifecycleResultAssembler {

    /**
     * 組裝建立金鑰結果 DTO。
     *
     * @param result 底層金鑰載體
     * @return {@link KeyMaterialCreatedResult}
     */
    public KeyMaterialCreatedResult toCreatedResult(KeyProviderMaterialResult result) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyMaterialCreatedResult(
                result.keyRef(),
                result.purpose(),
                result.algorithm(),
                result.protectionLevel(),
                result.providerId(),
                result.latestVersion(),
                result.deletionAllowed()
        );
    }

    /**
     * 組裝金鑰輪換結果 DTO。
     *
     * @param result            底層金鑰載體
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyRotatedResult}
     */
    public KeyRotatedResult toRotatedResult(KeyProviderMaterialResult result, boolean cachesInvalidated) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyRotatedResult(
                result.keyRef(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                cachesInvalidated
        );
    }

    /**
     * 組裝更新版本門檻策略結果 DTO。
     *
     * @param result            底層金鑰載體
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyVersionPolicyUpdatedResult}
     */
    public KeyVersionPolicyUpdatedResult toVersionPolicyUpdatedResult(
            KeyProviderMaterialResult result,
            boolean cachesInvalidated
    ) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyVersionPolicyUpdatedResult(
                result.keyRef(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                result.minEncryptionVersion(),
                cachesInvalidated
        );
    }

    /**
     * 組裝更新刪除保護狀態結果 DTO。
     *
     * @param result            底層金鑰載體
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyDeletionProtectionUpdatedResult}
     */
    public KeyDeletionProtectionUpdatedResult toDeletionProtectionUpdatedResult(
            KeyProviderMaterialResult result,
            boolean cachesInvalidated
    ) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyDeletionProtectionUpdatedResult(
                result.keyRef(),
                result.latestVersion(),
                result.deletionAllowed(),
                cachesInvalidated
        );
    }

    /**
     * 組裝裁剪舊版本結果 DTO。
     *
     * @param result            底層金鑰載體
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyVersionsTrimmedResult}
     */
    public KeyVersionsTrimmedResult toTrimmedResult(KeyProviderMaterialResult result, boolean cachesInvalidated) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyVersionsTrimmedResult(
                result.keyRef(),
                result.minAvailableVersion(),
                result.latestVersion(),
                cachesInvalidated
        );
    }

    /**
     * 組裝不可逆清除結果 DTO。
     *
     * @param keyRef            已清除之金鑰路徑
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyPurgedResult}
     */
    public KeyPurgedResult toPurgedResult(String keyRef, boolean cachesInvalidated) {
        Objects.requireNonNull(keyRef, "keyRef must not be null");
        return new KeyPurgedResult(keyRef, true, cachesInvalidated);
    }

    /**
     * 組裝 BYOK 匯入結果 DTO。
     *
     * @param result            底層金鑰載體
     * @param cachesInvalidated 是否已清除本地快取
     * @return {@link KeyVersionImportedResult}
     */
    public KeyVersionImportedResult toImportedResult(KeyProviderMaterialResult result, boolean cachesInvalidated) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyVersionImportedResult(
                result.keyRef(),
                result.purpose(),
                result.algorithm(),
                result.latestVersion(),
                result.providerId(),
                cachesInvalidated
        );
    }

    /**
     * 組裝單一金鑰詳細投影視圖。
     *
     * @param result 底層金鑰載體
     * @return {@link KeyMaterialGottenView}
     */
    public KeyMaterialGottenView toGottenView(KeyProviderMaterialResult result) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyMaterialGottenView(
                result.keyRef(),
                result.purpose(),
                result.algorithm(),
                result.protectionLevel(),
                result.providerId(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                result.minEncryptionVersion(),
                result.minAvailableVersion(),
                result.deletionAllowed(),
                result.exportable(),
                result.imported(),
                List.copyOf(result.versions())
        );
    }

    /**
     * 組裝金鑰清單投影視圖。
     *
     * @param result 底層清單載體
     * @return {@link KeyMaterialSearchedView}
     */
    public KeyMaterialSearchedView toSearchedView(KeyProviderListGottenResult result) {
        Objects.requireNonNull(result, "result must not be null");
        List<String> keys = List.copyOf(result.keyRefs());
        return new KeyMaterialSearchedView(keys, keys.size(), result.providerId());
    }

    /**
     * 將底層金鑰載體組裝為非機密目錄紀錄 {@link KeyCatalogRecord}（供選配持久化目錄同步）。
     *
     * @param result 底層金鑰載體
     * @param nowMs  目前時間（UTC Epoch 毫秒）
     * @return {@link KeyCatalogRecord}
     */
    public KeyCatalogRecord toCatalogRecord(KeyProviderMaterialResult result, long nowMs) {
        Objects.requireNonNull(result, "result must not be null");
        return new KeyCatalogRecord(
                result.keyRef(),
                result.purpose(),
                result.algorithm(),
                result.protectionLevel(),
                result.providerId(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                result.minEncryptionVersion(),
                result.minAvailableVersion(),
                result.deletionAllowed(),
                result.imported(),
                nowMs,
                nowMs
        );
    }
}
