package com.kms.module.application.assembler;

import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;
import com.kms.module.application.shared.dto.routing.CryptoBackendDescriptor;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;
import java.util.List;
import java.util.Objects;

/**
 * 多後端路由與遷移應用層結果組裝器（Assembler）。
 */
public class RoutingResultAssembler {

    /**
     * 組裝已註冊後端引擎清單查詢投影視圖。
     *
     * @param primaryProviderId 目前主力寫入引擎識別
     * @param backends          符合條件之後端描述清單
     * @return {@link CryptoBackendSearchedView}
     */
    public CryptoBackendSearchedView toSearchedView(
            String primaryProviderId,
            List<CryptoBackendDescriptor> backends
    ) {
        Objects.requireNonNull(primaryProviderId, "primaryProviderId must not be null");
        List<CryptoBackendDescriptor> copy = List.copyOf(Objects.requireNonNull(backends, "backends must not be null"));
        return new CryptoBackendSearchedView(primaryProviderId, copy, copy.size());
    }

    /**
     * 組裝切換主力寫入後端結果 DTO。
     *
     * @param previousProviderId 切換前主力引擎識別
     * @param currentProviderId  切換後主力引擎識別
     * @param cachesCleared      是否已同步清零本地安全快取
     * @return {@link PrimaryBackendSwitchedResult}
     */
    public PrimaryBackendSwitchedResult toSwitchedResult(
            String previousProviderId,
            String currentProviderId,
            boolean cachesCleared
    ) {
        return new PrimaryBackendSwitchedResult(previousProviderId, currentProviderId, cachesCleared);
    }

    /**
     * 組裝跨後端密文遷移結果 DTO。
     *
     * @param encodedCiphertext  遷移後新密文
     * @param ciphertextMode     密文類型（{@code SYMMETRIC} 或 {@code ENVELOPE}）
     * @param sourceProviderId   來源引擎識別
     * @param targetProviderId   目標引擎識別
     * @param sourceKeyRef       來源金鑰路徑
     * @param targetKeyRef       目標金鑰路徑
     * @param previousKeyVersion 來源版本號
     * @param newKeyVersion      目標版本號
     * @param plaintextExposed   是否經由受控記憶體解密重封
     * @return {@link CiphertextMigratedResult}
     */
    public CiphertextMigratedResult toMigratedResult(
            String encodedCiphertext,
            String ciphertextMode,
            String sourceProviderId,
            String targetProviderId,
            String sourceKeyRef,
            String targetKeyRef,
            int previousKeyVersion,
            int newKeyVersion,
            boolean plaintextExposed
    ) {
        return new CiphertextMigratedResult(
                encodedCiphertext,
                ciphertextMode,
                sourceProviderId,
                targetProviderId,
                sourceKeyRef,
                targetKeyRef,
                previousKeyVersion,
                newKeyVersion,
                plaintextExposed
        );
    }
}
