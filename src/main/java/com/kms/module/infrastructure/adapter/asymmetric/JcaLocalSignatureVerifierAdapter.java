package com.kms.module.infrastructure.adapter.asymmetric;

import com.kms.module.application.port.out.asymmetric.LocalSignatureVerifierPort;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import java.util.Objects;

/**
 * 基於 JDK JCA {@code Signature} 之本地數位簽章驗證適配器（Outbound Adapter）。
 */
public class JcaLocalSignatureVerifierAdapter implements LocalSignatureVerifierPort {

    private final JcaLocalSignatureVerifier verifier;

    /**
     * 建立本地 JCA 簽章驗證適配器。
     *
     * @param verifier JDK JCA 本地簽章驗證引擎
     */
    public JcaLocalSignatureVerifierAdapter(JcaLocalSignatureVerifier verifier) {
        this.verifier = Objects.requireNonNull(verifier, "verifier must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean supportsLocalVerify(KeyAlgorithm algorithm, boolean prehashed) {
        return verifier.supportsLocalVerify(algorithm, prehashed);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean verify(
            byte[] publicKeyDer,
            KeyAlgorithm algorithm,
            byte[] data,
            byte[] signature,
            boolean prehashed
    ) {
        return verifier.verify(publicKeyDer, algorithm, data, signature, prehashed);
    }
}
