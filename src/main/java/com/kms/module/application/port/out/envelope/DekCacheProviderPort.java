package com.kms.module.application.port.out.envelope;

import com.kms.module.application.shared.dto.provider.DataKeyGeneratedProviderResult;
import com.kms.module.application.shared.security.KeyRef;
import java.util.Optional;

/**
 * 信封加密 DEK 三維安全快取存取器 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>強制控管 TTL、MaxMessages 與 MaxBytes 三維上限，命中時必回傳獨立防禦性複本供單次操作後清零，
 * 達標或失效時同步清零快取中之原始 DEK。
 */
public interface DekCacheProviderPort {

    /**
     * 嘗試為指定 KEK 取得尚未超限的快取 DEK 並累計本次加密筆數與位元組數。
     *
     * @param keyRef       外層 KEK 邏輯金鑰路徑
     * @param messageBytes 本次待加密明文位元組數
     * @return 若命中且未超限回傳獨立複本之 {@link DataKeyGeneratedProviderResult}；否則回傳空
     */
    Optional<DataKeyGeneratedProviderResult> acquireForEncrypt(KeyRef keyRef, int messageBytes);

    /**
     * 將新產生的 DEK 寫入快取（同步計入首筆加密筆數與位元組數），並由快取擁有獨立複本生命週期。
     *
     * @param keyRef              外層 KEK 邏輯金鑰路徑
     * @param dataKey             新產生的 DataKey 載體
     * @param initialMessageBytes 首筆待加密明文位元組數
     */
    void storeForEncrypt(KeyRef keyRef, DataKeyGeneratedProviderResult dataKey, int initialMessageBytes);
}
