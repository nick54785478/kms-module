package com.kms.module.application.service.asymmetric;

import com.kms.module.application.assembler.AsymmetricCryptoResultAssembler;
import com.kms.module.application.port.in.asymmetric.GetPublicKeyUseCase;
import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.port.out.asymmetric.PublicKeyCacheProviderPort;
import com.kms.module.application.shared.dto.provider.AsymmetricPublicKeyProviderResult;
import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;
import java.util.Objects;
import java.util.Optional;

/**
 * 非對稱公鑰查詢應用服務（CQRS Query Service）。
 *
 * <p>實作 {@link GetPublicKeyUseCase}：當查詢帶有明確版本號時優先命中本地 Caffeine 公鑰快取；
 * 未命中或查詢最新版本時向底層引擎拉取標準化 X.509 PEM/DER 公鑰並回填快取。
 */
public class AsymmetricCryptoQueryService implements GetPublicKeyUseCase {

    private final AsymmetricCryptoProviderPort providerPort;
    private final PublicKeyCacheProviderPort publicKeyCachePort;
    private final AsymmetricCryptoResultAssembler assembler;

    /**
     * 建立非對稱公鑰查詢應用服務。
     *
     * @param providerPort       底層非對稱驅動 Port
     * @param publicKeyCachePort 本地公鑰快取 Port
     * @param assembler          非對稱結果組裝器
     */
    public AsymmetricCryptoQueryService(
            AsymmetricCryptoProviderPort providerPort,
            PublicKeyCacheProviderPort publicKeyCachePort,
            AsymmetricCryptoResultAssembler assembler
    ) {
        this.providerPort = Objects.requireNonNull(providerPort, "providerPort must not be null");
        this.publicKeyCachePort = Objects.requireNonNull(publicKeyCachePort, "publicKeyCachePort must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢並匯出指定非對稱金鑰版本（或最新版本）之標準化 X.509 PEM／DER 公鑰。
     *
     * <p>採 Cache-Aside 快取策略：僅當查詢路徑明確攜帶版本號時嘗試命中本地公鑰快取；
     * 若未帶版本號（查詢最新版）或快取未命中，則向底層安全引擎拉取公鑰並以精確版本號回填快取。
     *
     * @param query 公鑰查詢條件（含邏輯金鑰路徑與選填版本號）
     * @return {@link PublicKeyGottenView}（含 X.509 PEM／DER 公鑰、版本號、演算法與 {@code cacheHit} 旗標）
     */
    @Override
    public PublicKeyGottenView getPublicKey(GetPublicKeyQuery query) {
        Objects.requireNonNull(query, "query must not be null");
        KeyRef keyRef = query.keyRef();
        // 僅在明確指定版本號時查詢本地快取，避免未指定版本時誤讀舊版公鑰
        if (keyRef.hasVersion()) {
            Optional<AsymmetricPublicKeyProviderResult> cached = publicKeyCachePort.get(keyRef);
            if (cached.isPresent()) {
                return assembler.toPublicKeyView(keyRef, cached.get(), true);
            }
        }
        // 快取未命中或欲查詢最新版本：向底層引擎取得公鑰，並以精確版本號回填快取供後續驗章複用
        AsymmetricPublicKeyProviderResult fetched = providerPort.getPublicKey(keyRef);
        publicKeyCachePort.put(keyRef.withVersion(fetched.keyVersion()), fetched);
        return assembler.toPublicKeyView(keyRef, fetched, false);
    }
}
