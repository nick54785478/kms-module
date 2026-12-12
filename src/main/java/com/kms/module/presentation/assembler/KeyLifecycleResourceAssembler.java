package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionInfo;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import com.kms.module.presentation.resource.in.key.CreateKeyMaterialResource;
import com.kms.module.presentation.resource.in.key.ImportKeyVersionResource;
import com.kms.module.presentation.resource.in.key.PurgeKeyResource;
import com.kms.module.presentation.resource.in.key.RotateKeyResource;
import com.kms.module.presentation.resource.in.key.TrimKeyVersionsResource;
import com.kms.module.presentation.resource.in.key.UpdateKeyDeletionProtectionResource;
import com.kms.module.presentation.resource.in.key.UpdateKeyVersionPolicyResource;
import com.kms.module.presentation.resource.out.key.KeyDeletionProtectionUpdatedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialCreatedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialListedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialRetrievedResource;
import com.kms.module.presentation.resource.out.key.KeyPurgedResource;
import com.kms.module.presentation.resource.out.key.KeyRotatedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionImportedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionPolicyUpdatedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionRetrievedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionsTrimmedResource;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * 金鑰生命週期表現層與應用層防腐轉換器（ACL Assembler）。
 */
public class KeyLifecycleResourceAssembler {

    /**
     * 轉換建立金鑰請求資源為命令物件。
     *
     * @param resource 建立金鑰請求載體
     * @return {@link CreateKeyMaterialCommand}
     */
    public CreateKeyMaterialCommand toCreateCommand(CreateKeyMaterialResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Create key request body must not be null");
        }
        KeySpec spec = parseKeySpec(resource.purpose(), resource.algorithm(), resource.protectionLevel());
        boolean deletionAllowed = Boolean.TRUE.equals(resource.deletionAllowed());
        return new CreateKeyMaterialCommand(KeyRef.parse(resource.keyRef()), spec, deletionAllowed);
    }

    /**
     * 轉換輪換請求資源為命令物件。
     *
     * @param resource 輪換請求載體
     * @return {@link RotateKeyCommand}
     */
    public RotateKeyCommand toRotateCommand(RotateKeyResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Rotate key request body must not be null");
        }
        return new RotateKeyCommand(KeyRef.parse(resource.keyRef()));
    }

    /**
     * 轉換版本門檻策略更新請求資源為命令物件。
     *
     * @param resource 版本門檻策略請求載體
     * @return {@link UpdateKeyVersionPolicyCommand}
     */
    public UpdateKeyVersionPolicyCommand toUpdateVersionPolicyCommand(UpdateKeyVersionPolicyResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Update version policy request body must not be null");
        }
        return new UpdateKeyVersionPolicyCommand(
                KeyRef.parse(resource.keyRef()),
                resource.minDecryptionVersion(),
                resource.minEncryptionVersion()
        );
    }

    /**
     * 轉換刪除保護開關更新請求資源為命令物件。
     *
     * @param resource 刪除保護開關請求載體
     * @return {@link UpdateKeyDeletionProtectionCommand}
     */
    public UpdateKeyDeletionProtectionCommand toUpdateDeletionProtectionCommand(
            UpdateKeyDeletionProtectionResource resource
    ) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Update deletion protection request body must not be null");
        }
        if (resource.deletionAllowed() == null) {
            throw new InvalidKmsArgumentException("deletionAllowed must not be null");
        }
        return new UpdateKeyDeletionProtectionCommand(
                KeyRef.parse(resource.keyRef()),
                resource.deletionAllowed()
        );
    }

    /**
     * 轉換裁剪版本請求資源為命令物件。
     *
     * @param resource 裁剪版本請求載體
     * @return {@link TrimKeyVersionsCommand}
     */
    public TrimKeyVersionsCommand toTrimCommand(TrimKeyVersionsResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Trim versions request body must not be null");
        }
        return new TrimKeyVersionsCommand(KeyRef.parse(resource.keyRef()), resource.minAvailableVersion());
    }

    /**
     * 轉換不可逆清除請求資源為命令物件。
     *
     * @param resource 清除請求載體
     * @return {@link PurgeKeyCommand}
     */
    public PurgeKeyCommand toPurgeCommand(PurgeKeyResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Purge key request body must not be null");
        }
        return new PurgeKeyCommand(KeyRef.parse(resource.keyRef()), resource.confirmPurge());
    }

    /**
     * 轉換 BYOK 匯入請求資源為命令物件（安全解碼 Base64 並立即清零中間緩衝區）。
     *
     * @param resource BYOK 匯入請求載體
     * @return {@link ImportKeyVersionCommand}
     */
    public ImportKeyVersionCommand toImportCommand(ImportKeyVersionResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Import key request body must not be null");
        }
        if (resource.rawMaterialBase64() == null || resource.rawMaterialBase64().isBlank()) {
            throw new InvalidKmsArgumentException("rawMaterialBase64 must not be null or blank");
        }
        KeySpec spec = parseKeySpec(resource.purpose(), resource.algorithm(), resource.protectionLevel());
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(resource.rawMaterialBase64().trim());
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException("rawMaterialBase64 is not valid Base64");
        }
        SecretBytes material;
        try {
            material = SecretBytes.fromBytes(decoded);
        } finally {
            Arrays.fill(decoded, (byte) 0);
        }
        boolean allowRotation = Boolean.TRUE.equals(resource.allowRotation());
        return new ImportKeyVersionCommand(KeyRef.parse(resource.keyRef()), spec, material, allowRotation);
    }

    /**
     * 轉換單一金鑰查詢參數為查詢物件。
     *
     * @param rawKeyRef 金鑰路徑字串
     * @return {@link GetKeyMaterialQuery}
     */
    public GetKeyMaterialQuery toGetQuery(String rawKeyRef) {
        return new GetKeyMaterialQuery(KeyRef.parse(rawKeyRef));
    }

    /**
     * 轉換金鑰清單查詢參數為查詢物件。
     *
     * @param prefix 選填前綴過濾條件
     * @return {@link ListKeyMaterialsQuery}
     */
    public ListKeyMaterialsQuery toListQuery(String prefix) {
        return new ListKeyMaterialsQuery(prefix);
    }

    /**
     * 轉換建立金鑰結果為回應資源。
     *
     * @param result 建立金鑰結果 DTO
     * @return {@link KeyMaterialCreatedResource}
     */
    public KeyMaterialCreatedResource toCreatedResource(KeyMaterialCreatedResult result) {
        return new KeyMaterialCreatedResource(
                result.keyRef(),
                result.purpose().name(),
                result.algorithm().name(),
                result.protectionLevel().name(),
                result.providerId(),
                result.latestVersion(),
                result.deletionAllowed()
        );
    }

    /**
     * 轉換輪換結果為回應資源。
     *
     * @param result 輪換結果 DTO
     * @return {@link KeyRotatedResource}
     */
    public KeyRotatedResource toRotatedResource(KeyRotatedResult result) {
        return new KeyRotatedResource(
                result.keyRef(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換版本門檻策略更新結果為回應資源。
     *
     * @param result 版本門檻策略更新結果 DTO
     * @return {@link KeyVersionPolicyUpdatedResource}
     */
    public KeyVersionPolicyUpdatedResource toVersionPolicyUpdatedResource(KeyVersionPolicyUpdatedResult result) {
        return new KeyVersionPolicyUpdatedResource(
                result.keyRef(),
                result.latestVersion(),
                result.minDecryptionVersion(),
                result.minEncryptionVersion(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換刪除保護開關更新結果為回應資源。
     *
     * @param result 刪除保護開關更新結果 DTO
     * @return {@link KeyDeletionProtectionUpdatedResource}
     */
    public KeyDeletionProtectionUpdatedResource toDeletionProtectionUpdatedResource(
            KeyDeletionProtectionUpdatedResult result
    ) {
        return new KeyDeletionProtectionUpdatedResource(
                result.keyRef(),
                result.latestVersion(),
                result.deletionAllowed(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換裁剪結果為回應資源。
     *
     * @param result 裁剪結果 DTO
     * @return {@link KeyVersionsTrimmedResource}
     */
    public KeyVersionsTrimmedResource toTrimmedResource(KeyVersionsTrimmedResult result) {
        return new KeyVersionsTrimmedResource(
                result.keyRef(),
                result.minAvailableVersion(),
                result.latestVersion(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換清除結果為回應資源。
     *
     * @param result 清除結果 DTO
     * @return {@link KeyPurgedResource}
     */
    public KeyPurgedResource toPurgedResource(KeyPurgedResult result) {
        return new KeyPurgedResource(
                result.keyRef(),
                result.purged(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換 BYOK 匯入結果為回應資源。
     *
     * @param result 匯入結果 DTO
     * @return {@link KeyVersionImportedResource}
     */
    public KeyVersionImportedResource toImportedResource(KeyVersionImportedResult result) {
        return new KeyVersionImportedResource(
                result.keyRef(),
                result.purpose().name(),
                result.algorithm().name(),
                result.importedVersion(),
                result.providerId(),
                result.cachesInvalidated()
        );
    }

    /**
     * 轉換單一金鑰投影視圖為回應資源。
     *
     * @param view 金鑰詳細投影視圖
     * @return {@link KeyMaterialRetrievedResource}
     */
    public KeyMaterialRetrievedResource toRetrievedResource(KeyMaterialGottenView view) {
        List<KeyVersionRetrievedResource> versions = view.versions().stream()
                .map(this::toVersionResource)
                .toList();
        return new KeyMaterialRetrievedResource(
                view.keyRef(),
                view.purpose().name(),
                view.algorithm().name(),
                view.protectionLevel().name(),
                view.providerId(),
                view.latestVersion(),
                view.minDecryptionVersion(),
                view.minEncryptionVersion(),
                view.minAvailableVersion(),
                view.deletionAllowed(),
                view.exportable(),
                view.imported(),
                versions
        );
    }

    /**
     * 轉換金鑰清單投影視圖為回應資源。
     *
     * @param view 金鑰清單投影視圖
     * @return {@link KeyMaterialListedResource}
     */
    public KeyMaterialListedResource toListedResource(KeyMaterialSearchedView view) {
        return new KeyMaterialListedResource(view.keyRefs(), view.totalCount(), view.providerId());
    }

    private KeyVersionRetrievedResource toVersionResource(KeyVersionInfo info) {
        return new KeyVersionRetrievedResource(
                info.version(),
                info.available(),
                info.publicKeyPem(),
                info.createdAtMs()
        );
    }

    private KeySpec parseKeySpec(String rawPurpose, String rawAlgorithm, String rawProtectionLevel) {
        KeyPurpose purpose = parseEnum(KeyPurpose.class, rawPurpose, "purpose");
        KeyAlgorithm algorithm = parseEnum(KeyAlgorithm.class, rawAlgorithm, "algorithm");
        ProtectionLevel level = (rawProtectionLevel == null || rawProtectionLevel.isBlank())
                ? ProtectionLevel.SOFTWARE
                : parseEnum(ProtectionLevel.class, rawProtectionLevel, "protectionLevel");
        return new KeySpec(purpose, algorithm, level);
    }

    private <E extends Enum<E>> E parseEnum(Class<E> enumType, String raw, String fieldName) {
        if (raw == null || raw.isBlank()) {
            throw new InvalidKmsArgumentException(fieldName + " must not be null or blank");
        }
        try {
            return Enum.valueOf(enumType, raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException("Unsupported " + fieldName + ": " + raw);
        }
    }
}
