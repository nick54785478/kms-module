package com.kms.module.application.service.key;

import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.port.in.key.GetKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ListKeyMaterialsUseCase;
import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.shared.dto.provider.KeyProviderListGottenResult;
import com.kms.module.application.shared.dto.provider.KeyProviderMaterialResult;
import com.kms.module.application.shared.exception.KeyNotFoundException;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import java.util.Objects;

/**
 * 金鑰生命週期查詢應用服務（CQRS Query Service）。
 *
 * <p>實作 {@link GetKeyMaterialUseCase} 與 {@link ListKeyMaterialsUseCase}，提供無副作用之唯讀查詢投影。
 */
public class KeyLifecycleQueryService implements GetKeyMaterialUseCase, ListKeyMaterialsUseCase {

    private final KeyLifecycleProviderPort keyLifecycleProviderPort;
    private final KeyLifecycleResultAssembler assembler;

    /**
     * 建立金鑰生命週期查詢應用服務。
     *
     * @param keyLifecycleProviderPort 底層金鑰生命週期驅動 Port
     * @param assembler                結果組裝器
     */
    public KeyLifecycleQueryService(
            KeyLifecycleProviderPort keyLifecycleProviderPort,
            KeyLifecycleResultAssembler assembler
    ) {
        this.keyLifecycleProviderPort = Objects.requireNonNull(keyLifecycleProviderPort, "keyLifecycleProviderPort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyMaterialGottenView getKey(GetKeyMaterialQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        KeyProviderMaterialResult result = keyLifecycleProviderPort.getKey(query.keyRef().withoutVersion())
                .orElseThrow(() -> new KeyNotFoundException("Key not found: " + query.keyRef().canonicalKeyPath()));
        return assembler.toGottenView(result);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyMaterialSearchedView listKeys(ListKeyMaterialsQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        KeyProviderListGottenResult result = keyLifecycleProviderPort.listKeys(query.prefixFilter());
        return assembler.toSearchedView(result);
    }
}
