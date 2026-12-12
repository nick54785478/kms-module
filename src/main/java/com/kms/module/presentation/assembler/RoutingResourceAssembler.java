package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.routing.MigrateCiphertextBackendCommand;
import com.kms.module.application.shared.command.routing.SwitchPrimaryBackendCommand;
import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;
import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.query.routing.ListCryptoBackendsQuery;
import com.kms.module.application.shared.security.AadContext;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;
import com.kms.module.presentation.resource.in.routing.MigrateCiphertextBackendResource;
import com.kms.module.presentation.resource.in.routing.SwitchPrimaryBackendResource;
import com.kms.module.presentation.resource.out.routing.CiphertextMigratedResource;
import com.kms.module.presentation.resource.out.routing.CryptoBackendDescriptorResource;
import com.kms.module.presentation.resource.out.routing.CryptoBackendListedResource;
import com.kms.module.presentation.resource.out.routing.PrimaryBackendSwitchedResource;
import java.util.List;
import java.util.Locale;

/**
 * 多後端路由與跨後端遷移表現層防腐轉換器（ACL Assembler）。
 */
public class RoutingResourceAssembler {

    /**
     * 轉換保護等級查詢參數為 {@link ListCryptoBackendsQuery}。
     *
     * @param rawProtectionLevel 選填保護等級字串（例如 {@code SOFTWARE}、{@code HSM}、{@code EXTERNAL}）
     * @return {@link ListCryptoBackendsQuery}
     */
    public ListCryptoBackendsQuery toListQuery(String rawProtectionLevel) {
        if (rawProtectionLevel == null || rawProtectionLevel.isBlank()) {
            return new ListCryptoBackendsQuery(null);
        }
        try {
            ProtectionLevel level = ProtectionLevel.valueOf(rawProtectionLevel.trim().toUpperCase(Locale.ROOT));
            return new ListCryptoBackendsQuery(level);
        } catch (IllegalArgumentException ex) {
            throw new InvalidKmsArgumentException("Unsupported protectionLevel: " + rawProtectionLevel);
        }
    }

    /**
     * 轉換切換主力後端請求載體為命令物件。
     *
     * @param resource 切換主力後端請求載體
     * @return {@link SwitchPrimaryBackendCommand}
     */
    public SwitchPrimaryBackendCommand toSwitchPrimaryCommand(SwitchPrimaryBackendResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Switch primary backend request body must not be null");
        }
        return new SwitchPrimaryBackendCommand(resource.targetProviderId());
    }

    /**
     * 轉換跨後端密文遷移請求載體為命令物件。
     *
     * @param resource 跨後端遷移請求載體
     * @return {@link MigrateCiphertextBackendCommand}
     */
    public MigrateCiphertextBackendCommand toMigrateCommand(MigrateCiphertextBackendResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Migrate ciphertext request body must not be null");
        }
        KeyRef targetKeyRef = (resource.targetKeyRef() == null || resource.targetKeyRef().isBlank())
                ? null
                : KeyRef.parse(resource.targetKeyRef());
        AadContext aad = (resource.aad() == null || resource.aad().isEmpty())
                ? AadContext.empty()
                : AadContext.of(resource.aad());
        return new MigrateCiphertextBackendCommand(
                resource.encodedCiphertext(),
                resource.targetProviderId(),
                targetKeyRef,
                aad
        );
    }

    /**
     * 轉換後端引擎清單投影視圖為回應資源。
     *
     * @param view 後端清單投影視圖
     * @return {@link CryptoBackendListedResource}
     */
    public CryptoBackendListedResource toListedResource(CryptoBackendSearchedView view) {
        List<CryptoBackendDescriptorResource> items = view.backends().stream()
                .map(this::toDescriptorResource)
                .toList();
        return new CryptoBackendListedResource(view.primaryProviderId(), items, view.totalCount());
    }

    /**
     * 轉換切換主力後端結果 DTO 為回應資源。
     *
     * @param result 切換結果 DTO
     * @return {@link PrimaryBackendSwitchedResource}
     */
    public PrimaryBackendSwitchedResource toSwitchedResource(PrimaryBackendSwitchedResult result) {
        return new PrimaryBackendSwitchedResource(
                result.previousProviderId(),
                result.currentProviderId(),
                result.cachesCleared()
        );
    }

    /**
     * 轉換跨後端遷移結果 DTO 為回應資源。
     *
     * @param result 遷移結果 DTO
     * @return {@link CiphertextMigratedResource}
     */
    public CiphertextMigratedResource toMigratedResource(CiphertextMigratedResult result) {
        return new CiphertextMigratedResource(
                result.encodedCiphertext(),
                result.ciphertextMode(),
                result.sourceProviderId(),
                result.targetProviderId(),
                result.sourceKeyRef(),
                result.targetKeyRef(),
                result.previousKeyVersion(),
                result.newKeyVersion(),
                result.plaintextExposed()
        );
    }

    private CryptoBackendDescriptorResource toDescriptorResource(CryptoBackendDescriptor descriptor) {
        List<String> algos = descriptor.supportedAlgorithms().stream()
                .map(KeyAlgorithm::name)
                .toList();
        return new CryptoBackendDescriptorResource(
                descriptor.providerId(),
                descriptor.displayName(),
                descriptor.protectionLevel().name(),
                descriptor.primary(),
                descriptor.supportsNativeAadRewrap(),
                algos,
                descriptor.healthy()
        );
    }
}
