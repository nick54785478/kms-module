package com.kms.module.infrastructure.adapter.envelope;

import com.kms.module.application.port.out.envelope.LocalAeadEncryptorPort;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

/**
 * 基於 JDK JCA 與 Google Tink {@code StreamingAead} 之本地加密器適配器（Outbound Adapter）。
 */
public class JcaTinkLocalAeadEncryptorAdapter implements LocalAeadEncryptorPort {

    private final JcaAndTinkLocalAeadEngine engine;

    /**
     * 建立本地 AEAD 與串流加密適配器。
     *
     * @param engine JDK JCA 與 Tink 實作引擎
     */
    public JcaTinkLocalAeadEncryptorAdapter(JcaAndTinkLocalAeadEngine engine) {
        this.engine = Objects.requireNonNull(engine, "engine must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] encryptAead(SecretBytes dek, byte[] plaintext, byte[] boundAad) {
        return engine.encryptAead(dek, plaintext, boundAad);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public SecretBytes decryptAead(SecretBytes dek, byte[] aeadCipherPayload, byte[] boundAad) {
        return engine.decryptAead(dek, aeadCipherPayload, boundAad);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public OutputStream wrapEncryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            OutputStream destination
    ) {
        return engine.wrapEncryptingStream(dek, chunkSizeBytes, boundAad, destination);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public InputStream wrapDecryptingStream(
            SecretBytes dek,
            int chunkSizeBytes,
            byte[] boundAad,
            InputStream source
    ) {
        return engine.wrapDecryptingStream(dek, chunkSizeBytes, boundAad, source);
    }
}
