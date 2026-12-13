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
     * 查詢單一邏輯金鑰之完整中繼資料、版本策略門檻與非對稱公鑰清單（絕不回傳私密金鑰材料）。
     *
     * <p>查詢時會自動剝除路徑上選填的版本後綴，統一查回該邏輯金鑰之全版本清單。
     *
     * @param query 單一金鑰查詢條件（含邏輯金鑰路徑）
     * @return {@link KeyMaterialGottenView}
     * @throws KeyNotFoundException 若目標邏輯金鑰不存在
     */
    @Override
    public KeyMaterialGottenView getKey(GetKeyMaterialQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        KeyProviderMaterialResult result = keyLifecycleProviderPort.getKey(query.keyRef().withoutVersion())
                .orElseThrow(() -> new KeyNotFoundException("Key not found: " + query.keyRef().canonicalKeyPath()));
        return assembler.toGottenView(result);
    }

    /**
     * 依選填路徑前綴過濾條件列出目前引擎內所有邏輯金鑰路徑清單。
     *
     * @param query 金鑰清單查詢條件（可帶選填 {@code prefixFilter}）
     * @return {@link KeyMaterialSearchedView}（含符合之路徑清單、總筆數與 Provider 識別）
     */
    @Override
    public KeyMaterialSearchedView listKeys(ListKeyMaterialsQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        KeyProviderListGottenResult result = keyLifecycleProviderPort.listKeys(query.prefixFilter());
        return assembler.toSearchedView(result);
    }
}
