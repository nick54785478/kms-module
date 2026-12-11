package com.kms.module.infrastructure.adapter;

import static org.assertj.core.api.Assertions.assertThat;

import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.GetKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ImportKeyVersionUseCase;
import com.kms.module.application.port.in.key.ListKeyMaterialsUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.TrimKeyVersionsUseCase;
import com.kms.module.application.port.in.key.UpdateKeyConfigUseCase;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyConfigCommand;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.dto.key.KeyConfigUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import com.kms.module.config.KmsAutoConfiguration;
import java.security.SecureRandom;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/**
 * 真實 OpenBao 2.6.6 中間件端對端實機整合測試。
 *
 * <p>預設離線建置時自動略過；當環境變數 {@code KMS_OPENBAO_LIVE_TEST=true} 且設定
 * {@code KMS_OPENBAO_TOKEN} 時啟用，直接對接運作中之 OpenBao（預設 {@code http://localhost:8200}）
 * 驗證模組 01 與 02 完整流程，並於 {@code finally} 自動清除所有暫時建立之測試金鑰。
 */
@EnabledIfEnvironmentVariable(named = "KMS_OPENBAO_LIVE_TEST", matches = "true")
@SpringBootTest(
        classes = OpenBaoLiveIntegrationTest.LiveTestApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE
)
@ActiveProfiles("openbao")
class OpenBaoLiveIntegrationTest {

    @SpringBootConfiguration
    @ImportAutoConfiguration(KmsAutoConfiguration.class)
    static class LiveTestApplication {
    }

    @Autowired
    private GetBarrierStatusUseCase getBarrierStatusUseCase;

    @Autowired
    private CreateKeyMaterialUseCase createKeyMaterialUseCase;

    @Autowired
    private GetKeyMaterialUseCase getKeyMaterialUseCase;

    @Autowired
    private ListKeyMaterialsUseCase listKeyMaterialsUseCase;

    @Autowired
    private RotateKeyUseCase rotateKeyUseCase;

    @Autowired
    private UpdateKeyConfigUseCase updateKeyConfigUseCase;

    @Autowired
    private TrimKeyVersionsUseCase trimKeyVersionsUseCase;

    @Autowired
    private PurgeKeyUseCase purgeKeyUseCase;

    @Autowired
    private ImportKeyVersionUseCase importKeyVersionUseCase;

    /**
     * Feature: 真實 OpenBao 2.6.6 中間件端對端介接驗證
     * Scenario: 連線至已解封之 OpenBao 2.6.6，驗證狀態查詢、自動啟用 Transit、對稱/非對稱/HMAC 建鑰、
     *           輪換、門檻更新、裁剪、BYOK 匯入與最終自動清理
     *   Given 本機執行中且已解封之 OpenBao 2.6.6 容器（http://localhost:8200）與有效 Token
     *   When 透過 KMS Module UseCase 依序執行狀態查詢、建立 AES/Ed25519/HMAC 金鑰、輪換、更新組態、裁剪與 BYOK 匯入
     *   Then 所有操作皆由真實 OpenBao 2.6.6 正確處理並回傳 providerId="openbao" 與正確版本/公鑰資訊
     *   And 測試結束後所有暫時測試金鑰皆已透過 purgeKey 清除不殘留
     */
    @Test
    void shouldExecuteFullLifecycleAgainstRealOpenBaoServer() {
        BarrierStatusGottenView barrierView = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());
        assertThat(barrierView.initialized()).isTrue();
        assertThat(barrierView.status()).isEqualTo(BarrierStatus.UNSEALED);

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        KeyRef aesRef = KeyRef.parse("keys/live-aes-" + suffix);
        KeyRef edRef = KeyRef.parse("keys/live-ed25519-" + suffix);
        KeyRef hmacRef = KeyRef.parse("keys/live-hmac-" + suffix);
        KeyRef byokRef = KeyRef.parse("keys/live-byok-" + suffix);

        try {
            // 1. 對稱 AES-256-GCM 建鑰、輪換、組態更新、裁剪
            KeyMaterialCreatedResult aesCreated = createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    aesRef,
                    new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                    true
            ));
            assertThat(aesCreated.providerId()).isEqualTo("openbao");
            assertThat(aesCreated.latestVersion()).isEqualTo(1);

            KeyRotatedResult rotated = rotateKeyUseCase.rotateKey(new RotateKeyCommand(aesRef));
            assertThat(rotated.latestVersion()).isEqualTo(2);

            KeyConfigUpdatedResult updated = updateKeyConfigUseCase.updateKeyConfig(
                    new UpdateKeyConfigCommand(aesRef, 2, 2, true)
            );
            assertThat(updated.minDecryptionVersion()).isEqualTo(2);
            assertThat(updated.minEncryptionVersion()).isEqualTo(2);

            KeyVersionsTrimmedResult trimmed = trimKeyVersionsUseCase.trimKeyVersions(
                    new TrimKeyVersionsCommand(aesRef, 2)
            );
            assertThat(trimmed.minAvailableVersion()).isEqualTo(2);

            // 2. 非對稱 Ed25519 建鑰與公鑰 PEM + ISO-8601 時間解析
            createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    edRef,
                    new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                    true
            ));
            KeyMaterialGottenView edView = getKeyMaterialUseCase.getKey(new GetKeyMaterialQuery(edRef));
            assertThat(edView.exportable()).isFalse();
            assertThat(edView.versions()).hasSize(1);
            assertThat(edView.versions().get(0).publicKeyPem()).isNotBlank();
            assertThat(edView.versions().get(0).createdAtMs()).isPositive();

            // 3. HMAC-SHA256 建鑰
            KeyMaterialCreatedResult hmacCreated = createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                    hmacRef,
                    new KeySpec(KeyPurpose.MAC, KeyAlgorithm.HMAC_SHA256, ProtectionLevel.SOFTWARE),
                    true
            ));
            assertThat(hmacCreated.latestVersion()).isEqualTo(1);

            // 4. BYOK 真實 RSA-4096 OAEP-SHA256 + RFC 5649 AES-KWP 包裹匯入 OpenBao
            byte[] rawByokBytes = new byte[32];
            new SecureRandom().nextBytes(rawByokBytes);
            SecretBytes rawByokSecret = SecretBytes.fromBytes(rawByokBytes);
            KeyVersionImportedResult byokImported = importKeyVersionUseCase.importKeyVersion(
                    new ImportKeyVersionCommand(
                            byokRef,
                            new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                            rawByokSecret,
                            true
                    )
            );
            assertThat(byokImported.importedVersion()).isEqualTo(1);
            assertThat(byokImported.providerId()).isEqualTo("openbao");
            assertThat(rawByokSecret.isZeroized()).isTrue();

            updateKeyConfigUseCase.updateKeyConfig(new UpdateKeyConfigCommand(byokRef, null, null, true));

            // 5. 前綴查詢確認全部 4 把測試金鑰存在於 OpenBao Transit
            KeyMaterialSearchedView listView = listKeyMaterialsUseCase.listKeys(new ListKeyMaterialsQuery("keys/live-"));
            assertThat(listView.keyRefs()).contains(
                    aesRef.canonicalKeyPath(),
                    edRef.canonicalKeyPath(),
                    hmacRef.canonicalKeyPath(),
                    byokRef.canonicalKeyPath()
            );
        } finally {
            safePurge(aesRef);
            safePurge(edRef);
            safePurge(hmacRef);
            safePurge(byokRef);
        }
    }

    private void safePurge(KeyRef keyRef) {
        try {
            purgeKeyUseCase.purgeKey(new PurgeKeyCommand(keyRef, true));
        } catch (RuntimeException ignored) {
            // Cleanup best-effort when an earlier step failed before key creation.
        }
    }
}
