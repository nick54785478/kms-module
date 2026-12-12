package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.key.CreateKeyMaterialUseCase;
import com.kms.module.application.port.in.key.GetKeyMaterialUseCase;
import com.kms.module.application.port.in.key.ImportKeyVersionUseCase;
import com.kms.module.application.port.in.key.ListKeyMaterialsUseCase;
import com.kms.module.application.port.in.key.PurgeKeyUseCase;
import com.kms.module.application.port.in.key.RotateKeyUseCase;
import com.kms.module.application.port.in.key.TrimKeyVersionsUseCase;
import com.kms.module.application.port.in.key.UpdateKeyDeletionProtectionUseCase;
import com.kms.module.application.port.in.key.UpdateKeyVersionPolicyUseCase;
import com.kms.module.application.shared.command.key.CreateKeyMaterialCommand;
import com.kms.module.application.shared.command.key.ImportKeyVersionCommand;
import com.kms.module.application.shared.command.key.PurgeKeyCommand;
import com.kms.module.application.shared.command.key.RotateKeyCommand;
import com.kms.module.application.shared.command.key.TrimKeyVersionsCommand;
import com.kms.module.application.shared.command.key.UpdateKeyDeletionProtectionCommand;
import com.kms.module.application.shared.command.key.UpdateKeyVersionPolicyCommand;
import com.kms.module.application.shared.dto.key.KeyDeletionProtectionUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyMaterialCreatedResult;
import com.kms.module.application.shared.dto.key.KeyPurgedResult;
import com.kms.module.application.shared.dto.key.KeyRotatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionImportedResult;
import com.kms.module.application.shared.dto.key.KeyVersionPolicyUpdatedResult;
import com.kms.module.application.shared.dto.key.KeyVersionsTrimmedResult;
import com.kms.module.application.shared.query.key.GetKeyMaterialQuery;
import com.kms.module.application.shared.query.key.ListKeyMaterialsQuery;
import com.kms.module.application.shared.view.key.KeyMaterialGottenView;
import com.kms.module.application.shared.view.key.KeyMaterialSearchedView;
import com.kms.module.presentation.assembler.KeyLifecycleResourceAssembler;
import com.kms.module.presentation.resource.in.key.CreateKeyMaterialResource;
import com.kms.module.presentation.resource.in.key.ImportKeyVersionResource;
import com.kms.module.presentation.resource.in.key.PurgeKeyResource;
import com.kms.module.presentation.resource.in.key.RotateKeyResource;
import com.kms.module.presentation.resource.in.key.TrimKeyVersionsResource;
import com.kms.module.presentation.resource.in.key.UpdateKeyDeletionProtectionResource;
import com.kms.module.presentation.resource.in.key.UpdateKeyVersionPolicyResource;
import com.kms.module.presentation.resource.out.key.KeyDeletionProtectionUpdatedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialCreatedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialListedResource;
import com.kms.module.presentation.resource.out.key.KeyMaterialRetrievedResource;
import com.kms.module.presentation.resource.out.key.KeyPurgedResource;
import com.kms.module.presentation.resource.out.key.KeyRotatedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionImportedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionPolicyUpdatedResource;
import com.kms.module.presentation.resource.out.key.KeyVersionsTrimmedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 金鑰生命週期與 BYOK REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 02（Key Lifecycle &amp; BYOK）全部 9 項 HTTP API 端點，
 * 僅依賴應用層 Inbound UseCase 介面與 {@link KeyLifecycleResourceAssembler}，
 * 嚴格落實六角形架構之表現層防腐邊界。
 */
@RestController
@RequestMapping("/api/v1/kms/keys")
@Tag(name = "02. Key Lifecycle & BYOK", description = "業務金鑰建立、查詢、輪換、版本門檻策略、刪除保護開關、裁剪、清除與 BYOK 匯入 API")
public class KeyLifecycleController {

    private final CreateKeyMaterialUseCase createKeyMaterialUseCase;
    private final GetKeyMaterialUseCase getKeyMaterialUseCase;
    private final ListKeyMaterialsUseCase listKeyMaterialsUseCase;
    private final RotateKeyUseCase rotateKeyUseCase;
    private final UpdateKeyVersionPolicyUseCase updateKeyVersionPolicyUseCase;
    private final UpdateKeyDeletionProtectionUseCase updateKeyDeletionProtectionUseCase;
    private final TrimKeyVersionsUseCase trimKeyVersionsUseCase;
    private final PurgeKeyUseCase purgeKeyUseCase;
    private final ImportKeyVersionUseCase importKeyVersionUseCase;
    private final KeyLifecycleResourceAssembler assembler;

    /**
     * 建立金鑰生命週期 REST 控制器。
     *
     * @param createKeyMaterialUseCase           建立金鑰 UseCase
     * @param getKeyMaterialUseCase              查詢單一金鑰 UseCase
     * @param listKeyMaterialsUseCase            列出金鑰清單 UseCase
     * @param rotateKeyUseCase                   輪換金鑰 UseCase
     * @param updateKeyVersionPolicyUseCase      更新金鑰版本門檻策略 UseCase
     * @param updateKeyDeletionProtectionUseCase 更新金鑰刪除保護開關 UseCase
     * @param trimKeyVersionsUseCase             裁剪舊版本 UseCase
     * @param purgeKeyUseCase                    不可逆清除金鑰 UseCase
     * @param importKeyVersionUseCase            BYOK 匯入金鑰版本 UseCase
     * @param assembler                          表現層資源防腐轉換器
     */
    public KeyLifecycleController(
            CreateKeyMaterialUseCase createKeyMaterialUseCase,
            GetKeyMaterialUseCase getKeyMaterialUseCase,
            ListKeyMaterialsUseCase listKeyMaterialsUseCase,
            RotateKeyUseCase rotateKeyUseCase,
            UpdateKeyVersionPolicyUseCase updateKeyVersionPolicyUseCase,
            UpdateKeyDeletionProtectionUseCase updateKeyDeletionProtectionUseCase,
            TrimKeyVersionsUseCase trimKeyVersionsUseCase,
            PurgeKeyUseCase purgeKeyUseCase,
            ImportKeyVersionUseCase importKeyVersionUseCase,
            KeyLifecycleResourceAssembler assembler
    ) {
        this.createKeyMaterialUseCase = Objects.requireNonNull(createKeyMaterialUseCase, "createKeyMaterialUseCase must not be null");
        this.getKeyMaterialUseCase = Objects.requireNonNull(getKeyMaterialUseCase, "getKeyMaterialUseCase must not be null");
        this.listKeyMaterialsUseCase = Objects.requireNonNull(listKeyMaterialsUseCase, "listKeyMaterialsUseCase must not be null");
        this.rotateKeyUseCase = Objects.requireNonNull(rotateKeyUseCase, "rotateKeyUseCase must not be null");
        this.updateKeyVersionPolicyUseCase = Objects.requireNonNull(
                updateKeyVersionPolicyUseCase,
                "updateKeyVersionPolicyUseCase must not be null"
        );
        this.updateKeyDeletionProtectionUseCase = Objects.requireNonNull(
                updateKeyDeletionProtectionUseCase,
                "updateKeyDeletionProtectionUseCase must not be null"
        );
        this.trimKeyVersionsUseCase = Objects.requireNonNull(trimKeyVersionsUseCase, "trimKeyVersionsUseCase must not be null");
        this.purgeKeyUseCase = Objects.requireNonNull(purgeKeyUseCase, "purgeKeyUseCase must not be null");
        this.importKeyVersionUseCase = Objects.requireNonNull(importKeyVersionUseCase, "importKeyVersionUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 建立新的邏輯業務金鑰與第 1 版真實金鑰材料。
     *
     * @param resource 建立金鑰請求載體
     * @return {@code 201 Created} 與 {@link KeyMaterialCreatedResource}
     */
    @PostMapping
    @Operation(summary = "建立業務金鑰", description = "於已解封之保險箱內鑄造新的對稱、非對稱或 HMAC 邏輯金鑰（預設不可匯出）")
    public ResponseEntity<KeyMaterialCreatedResource> createKey(
            @RequestBody CreateKeyMaterialResource resource
    ) {
        CreateKeyMaterialCommand command = assembler.toCreateCommand(resource);
        KeyMaterialCreatedResult result = createKeyMaterialUseCase.createKey(command);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(assembler.toCreatedResource(result));
    }

    /**
     * 查詢單一邏輯金鑰之完整中繼資料、版本門檻與非對稱公鑰清單。
     *
     * @param keyRef 邏輯金鑰路徑（支援 GCP 風格或簡短階層路徑）
     * @return {@code 200 OK} 與 {@link KeyMaterialRetrievedResource}
     */
    @GetMapping("/detail")
    @Operation(summary = "查詢單一金鑰詳細資訊", description = "依金鑰邏輯路徑查詢版本清單、加減密最低版本門檻與公鑰 PEM（絕不回傳私鑰或對稱明文）")
    public ResponseEntity<KeyMaterialRetrievedResource> getKey(
            @Parameter(description = "金鑰邏輯路徑，例如 keys/payment-kek 或 projects/demo/locations/global/keyRings/orders/cryptoKeys/payment-kek", required = true)
            @RequestParam("keyRef") String keyRef
    ) {
        GetKeyMaterialQuery query = assembler.toGetQuery(keyRef);
        KeyMaterialGottenView view = getKeyMaterialUseCase.getKey(query);
        return ResponseEntity.ok(assembler.toRetrievedResource(view));
    }

    /**
     * 列出符合選填前綴條件之邏輯金鑰清單。
     *
     * @param prefix 選填之金鑰路徑前綴過濾條件
     * @return {@code 200 OK} 與 {@link KeyMaterialListedResource}
     */
    @GetMapping
    @Operation(summary = "列出金鑰清單", description = "列出目前引擎內所有邏輯金鑰路徑，可選擇以 prefix 前綴過濾")
    public ResponseEntity<KeyMaterialListedResource> listKeys(
            @Parameter(description = "選填之路徑前綴過濾條件，例如 keys/payment")
            @RequestParam(value = "prefix", required = false) String prefix
    ) {
        ListKeyMaterialsQuery query = assembler.toListQuery(prefix);
        KeyMaterialSearchedView view = listKeyMaterialsUseCase.listKeys(query);
        return ResponseEntity.ok(assembler.toListedResource(view));
    }

    /**
     * 輪換金鑰產生新版本（vN -> vN+1）並同步失效本地快取。
     *
     * @param resource 輪換金鑰請求載體
     * @return {@code 200 OK} 與 {@link KeyRotatedResource}
     */
    @PostMapping("/rotate")
    @Operation(summary = "輪換金鑰版本", description = "為指定邏輯金鑰產生遞增之最新版本並保留舊版解密相容性，同步清除相關快取")
    public ResponseEntity<KeyRotatedResource> rotateKey(
            @RequestBody RotateKeyResource resource
    ) {
        RotateKeyCommand command = assembler.toRotateCommand(resource);
        KeyRotatedResult result = rotateKeyUseCase.rotateKey(command);
        return ResponseEntity.ok(assembler.toRotatedResource(result));
    }

    /**
     * 更新金鑰最低解密與加密版本門檻策略（日常輪換軟停用／回滾專用）。
     *
     * @param resource 版本門檻策略請求載體
     * @return {@code 200 OK} 與 {@link KeyVersionPolicyUpdatedResource}
     */
    @PutMapping("/version-policy")
    @Operation(
            summary = "更新金鑰版本門檻策略",
            description = "調整最低允許解密版本（minDecryptionVersion）與最低允許加密版本（minEncryptionVersion），用於輪換後軟停用舊版或秒級回滾"
    )
    public ResponseEntity<KeyVersionPolicyUpdatedResource> updateKeyVersionPolicy(
            @RequestBody UpdateKeyVersionPolicyResource resource
    ) {
        UpdateKeyVersionPolicyCommand command = assembler.toUpdateVersionPolicyCommand(resource);
        KeyVersionPolicyUpdatedResult result = updateKeyVersionPolicyUseCase.updateKeyVersionPolicy(command);
        return ResponseEntity.ok(assembler.toVersionPolicyUpdatedResource(result));
    }

    /**
     * 開啟或關閉金鑰刪除保護開關（高風險報廢前置關卡，獨立便於 RBAC 權限隔離與稽核告警）。
     *
     * @param resource 刪除保護開關請求載體
     * @return {@code 200 OK} 與 {@link KeyDeletionProtectionUpdatedResource}
     */
    @PutMapping("/deletion-protection")
    @Operation(
            summary = "更新金鑰刪除保護開關",
            description = "高風險操作：開啟（deletionAllowed=true）或關閉金鑰刪除保護鎖，需先解鎖後方可呼叫 POST /purge 永久清除金鑰"
    )
    public ResponseEntity<KeyDeletionProtectionUpdatedResource> updateKeyDeletionProtection(
            @RequestBody UpdateKeyDeletionProtectionResource resource
    ) {
        UpdateKeyDeletionProtectionCommand command = assembler.toUpdateDeletionProtectionCommand(resource);
        KeyDeletionProtectionUpdatedResult result =
                updateKeyDeletionProtectionUseCase.updateKeyDeletionProtection(command);
        return ResponseEntity.ok(assembler.toDeletionProtectionUpdatedResource(result));
    }

    /**
     * 裁剪並永久抹除低於指定最低可用版本號之舊版本金鑰材料。
     *
     * @param resource 裁剪版本請求載體
     * @return {@code 200 OK} 與 {@link KeyVersionsTrimmedResource}
     */
    @PostMapping("/trim")
    @Operation(summary = "裁剪並抹除舊版金鑰", description = "不可逆清零低於 minAvailableVersion 之舊版本材料（常用於定期退役或外洩止損）")
    public ResponseEntity<KeyVersionsTrimmedResource> trimKeyVersions(
            @RequestBody TrimKeyVersionsResource resource
    ) {
        TrimKeyVersionsCommand command = assembler.toTrimCommand(resource);
        KeyVersionsTrimmedResult result = trimKeyVersionsUseCase.trimKeyVersions(command);
        return ResponseEntity.ok(assembler.toTrimmedResource(result));
    }

    /**
     * 不可逆清除整把邏輯金鑰及其所有歷史版本（雙重防護：需先開啟 deletionAllowed 且 confirmPurge=true）。
     *
     * @param resource 清除金鑰請求載體
     * @return {@code 200 OK} 與 {@link KeyPurgedResource}
     */
    @PostMapping("/purge")
    @Operation(summary = "不可逆清除整把金鑰", description = "永久銷毀整把邏輯金鑰與全部歷史版本；須先透過 PUT /config 開啟 deletionAllowed 且傳入 confirmPurge=true")
    public ResponseEntity<KeyPurgedResource> purgeKey(
            @RequestBody PurgeKeyResource resource
    ) {
        PurgeKeyCommand command = assembler.toPurgeCommand(resource);
        KeyPurgedResult result = purgeKeyUseCase.purgeKey(command);
        return ResponseEntity.ok(assembler.toPurgedResource(result));
    }

    /**
     * 匯入企業自有金鑰材料（BYOK — Bring Your Own Key）。
     *
     * @param resource BYOK 匯入請求載體（內含 Base64 編碼原始金鑰材料）
     * @return {@code 201 Created} 與 {@link KeyVersionImportedResource}
     */
    @PostMapping("/import")
    @Operation(summary = "匯入自有金鑰 (BYOK)", description = "將 Base64 編碼之外部金鑰材料安全包裹匯入（OpenBao 採 RSA-OAEP-SHA256 + AES-KWP），匯入後立即清零記憶體")
    public ResponseEntity<KeyVersionImportedResource> importKeyVersion(
            @RequestBody ImportKeyVersionResource resource
    ) {
        ImportKeyVersionCommand command = assembler.toImportCommand(resource);
        KeyVersionImportedResult result = importKeyVersionUseCase.importKeyVersion(command);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(assembler.toImportedResource(result));
    }
}
