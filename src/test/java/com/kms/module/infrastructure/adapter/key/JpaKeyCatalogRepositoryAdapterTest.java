package com.kms.module.infrastructure.adapter.key;

import com.kms.module.infrastructure.adapter.audit.JpaAuditTrailRepositoryAdapter;
import static org.assertj.core.api.Assertions.assertThat;

import com.kms.module.application.port.in.audit.VerifyAuditChainUseCase;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.UpdateKeyDeletionProtectionUseCase;
import com.kms.module.application.port.in.key.UpdateKeyVersionPolicyUseCase;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.query.audit.VerifyAuditChainQuery;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.KeyRef;
import com.kms.module.application.shared.security.KeySpec;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.infrastructure.persistence.audit.entity.AuditLogEntity;
import com.kms.module.infrastructure.persistence.audit.repository.AuditLogJpaRepository;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

/**
 * 選配 JPA 金鑰目錄實體（{@code kms_key_catalog}）與 {@link JpaKeyCatalogRepositoryAdapter} 之 H2 資料庫整合測試。
 */
@SpringBootTest(
        classes = JpaKeyCatalogRepositoryAdapterTest.TestJpaApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE
)
@TestPropertySource(properties = {
        "kms.provider=in-memory",
        "kms.persistence.jpa.enabled=true",
        "spring.datasource.url=jdbc:h2:mem:kms_catalog_test;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
class JpaKeyCatalogRepositoryAdapterTest {

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class TestJpaApplication {
    }

    @Autowired
    private KeyCatalogRepositoryPort keyCatalogRepositoryPort;

    @Autowired
    private AuditTrailRepositoryPort auditTrailRepositoryPort;

    @Autowired
    private VerifyAuditChainUseCase verifyAuditChainUseCase;

    @Autowired
    private AuditLogJpaRepository auditLogJpaRepository;

    @Autowired
    private InitializeBarrierUseCase initializeBarrierUseCase;

    @Autowired
    private UnsealBarrierUseCase unsealBarrierUseCase;

    @Autowired
    private CreateKeyMaterialUseCase createKeyMaterialUseCase;

    @Autowired
    private RotateKeyUseCase rotateKeyUseCase;

    @Autowired
    private UpdateKeyVersionPolicyUseCase updateKeyVersionPolicyUseCase;

    @Autowired
    private UpdateKeyDeletionProtectionUseCase updateKeyDeletionProtectionUseCase;

    @Autowired
    private PurgeKeyUseCase purgeKeyUseCase;

    /**
     * Feature: 選配 JPA 金鑰目錄自動裝配與端對端持久化同步
     * Scenario: 開啟 kms.persistence.jpa.enabled=true 後，建鑰、輪換、更新組態與清除皆即時同步至 H2 kms_key_catalog 資料表
     *   Given 啟用 kms.persistence.jpa.enabled=true 與 H2 記憶體資料庫的 Spring Boot 測試環境
     *   When 初始化並解封保險箱後，依序建立兩把不同用途金鑰、輪換其中一把、開啟 deletionAllowed 並清除
     *   Then KeyCatalogRepositoryPort 應自動裝配為 JpaKeyCatalogRepositoryAdapter
     *   And 建鑰後 H2 可透過 findByKeyRef、findByPrefix、findByPurpose 查得非敏感中繼資料
     *   And 輪換後 latestVersion 更新為 2 且原始 createdAtMs 保持不變
     *   And 清除後該筆金鑰目錄紀錄亦從 H2 移除
     */
    @Test
    void shouldPersistSyncQueryAndDeleteKeyCatalogMetadataInH2Database() {
        assertThat(keyCatalogRepositoryPort).isInstanceOf(JpaKeyCatalogRepositoryAdapter.class);
        assertThat(auditTrailRepositoryPort).isInstanceOf(JpaAuditTrailRepositoryAdapter.class);

        BarrierInitializedResult init = initializeBarrierUseCase.initialize(new InitializeBarrierCommand(3, 2));
        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(init.unsealShares().get(0)));
        unsealBarrierUseCase.unseal(new UnsealBarrierCommand(init.unsealShares().get(1)));

        KeyRef aesRef = KeyRef.parse("keys/orders-payment-kek");
        KeyRef signRef = KeyRef.parse("keys/orders-audit-sign");

        createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                aesRef,
                new KeySpec(KeyPurpose.ENCRYPT_DECRYPT, KeyAlgorithm.AES_256_GCM, ProtectionLevel.SOFTWARE),
                false
        ));
        createKeyMaterialUseCase.createKey(new CreateKeyMaterialCommand(
                signRef,
                new KeySpec(KeyPurpose.ASYMMETRIC_SIGN, KeyAlgorithm.ED25519, ProtectionLevel.SOFTWARE),
                false
        ));

        Optional<KeyCatalogRecord> createdRecordOpt = keyCatalogRepositoryPort.findByKeyRef(aesRef.canonicalKeyPath());
        assertThat(createdRecordOpt).isPresent();
        KeyCatalogRecord createdRecord = createdRecordOpt.get();
        assertThat(createdRecord.latestVersion()).isEqualTo(1);
        assertThat(createdRecord.purpose()).isEqualTo(KeyPurpose.ENCRYPT_DECRYPT);
        assertThat(createdRecord.algorithm()).isEqualTo(KeyAlgorithm.AES_256_GCM);
        assertThat(createdRecord.deletionAllowed()).isFalse();
        long originalCreatedAtMs = createdRecord.createdAtMs();

        List<KeyCatalogRecord> byPrefix = keyCatalogRepositoryPort.findByPrefix("keys/orders-");
        assertThat(byPrefix).extracting(KeyCatalogRecord::keyRef)
                .containsExactly("keys/orders-audit-sign", "keys/orders-payment-kek");

        List<KeyCatalogRecord> signKeys = keyCatalogRepositoryPort.findByPurpose(KeyPurpose.ASYMMETRIC_SIGN);
        assertThat(signKeys).extracting(KeyCatalogRecord::keyRef)
                .containsExactly("keys/orders-audit-sign");

        rotateKeyUseCase.rotateKey(new RotateKeyCommand(aesRef));
        updateKeyVersionPolicyUseCase.updateKeyVersionPolicy(new UpdateKeyVersionPolicyCommand(aesRef, 2, null));
        updateKeyDeletionProtectionUseCase.updateKeyDeletionProtection(
                new UpdateKeyDeletionProtectionCommand(aesRef, true)
        );

        KeyCatalogRecord updatedRecord = keyCatalogRepositoryPort.findByKeyRef(aesRef.canonicalKeyPath()).orElseThrow();
        assertThat(updatedRecord.latestVersion()).isEqualTo(2);
        assertThat(updatedRecord.minDecryptionVersion()).isEqualTo(2);
        assertThat(updatedRecord.deletionAllowed()).isTrue();
        assertThat(updatedRecord.createdAtMs()).isEqualTo(originalCreatedAtMs);
        assertThat(updatedRecord.updatedAtMs()).isGreaterThanOrEqualTo(originalCreatedAtMs);

        purgeKeyUseCase.purgeKey(new PurgeKeyCommand(aesRef, true));
        assertThat(keyCatalogRepositoryPort.findByKeyRef(aesRef.canonicalKeyPath())).isEmpty();

        List<AuditLogEntity> auditLogs = auditLogJpaRepository.findAllByOrderBySequenceNumberAsc();
        assertThat(auditLogs).hasSizeGreaterThanOrEqualTo(8);
        assertThat(auditLogs.get(0).getSequenceNumber()).isEqualTo(1L);
        assertThat(auditLogs).extracting(AuditLogEntity::getOperation)
                .contains("key.create", "key.rotate", "key.updateVersionPolicy", "key.updateDeletionProtection", "key.purge");

        AuditChainVerifiedView verified = verifyAuditChainUseCase.verifyChain(new VerifyAuditChainQuery());
        assertThat(verified.valid()).isTrue();
        assertThat(verified.verifiedCount()).isEqualTo(auditLogs.size());
        assertThat(verified.firstBrokenSequence()).isNull();
    }
}
