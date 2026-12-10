package com.kms.module.presentation.controller;

import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.command.barrier.RekeyBarrierCommand;
import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.port.in.barrier.GetBarrierStatusUseCase;
import com.kms.module.application.port.in.barrier.InitializeBarrierUseCase;
import com.kms.module.application.port.in.barrier.RekeyBarrierUseCase;
import com.kms.module.application.port.in.barrier.SealBarrierUseCase;
import com.kms.module.application.port.in.barrier.UnsealBarrierUseCase;
import com.kms.module.application.shared.query.barrier.GetBarrierStatusQuery;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.resource.in.InitializeBarrierResource;
import com.kms.module.presentation.resource.in.RekeyBarrierResource;
import com.kms.module.presentation.resource.in.SealBarrierResource;
import com.kms.module.presentation.resource.in.UnsealBarrierResource;
import com.kms.module.presentation.resource.out.BarrierInitializedResource;
import com.kms.module.presentation.resource.out.BarrierRekeyedResource;
import com.kms.module.presentation.resource.out.BarrierRetrievedResource;
import com.kms.module.presentation.resource.out.BarrierSealedResource;
import com.kms.module.presentation.resource.out.BarrierUnsealedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 金鑰保險箱 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 01（Vault &amp; Seal）之 HTTP API 供測試與維運整合使用；
 * 本控制器僅依賴應用層 Inbound UseCase 介面與 {@link BarrierResourceAssembler}，
 * 嚴格維持六角形架構之分層邊界。
 */
@RestController
@RequestMapping("/api/v1/kms/barrier")
@Tag(name = "01. Vault & Seal (Barrier)", description = "金鑰保險箱初始化、解封、封存、更換分片與狀態查詢 API")
public class BarrierController {

    private final InitializeBarrierUseCase initializeBarrierUseCase;
    private final UnsealBarrierUseCase unsealBarrierUseCase;
    private final SealBarrierUseCase sealBarrierUseCase;
    private final RekeyBarrierUseCase rekeyBarrierUseCase;
    private final GetBarrierStatusUseCase getBarrierStatusUseCase;
    private final BarrierResourceAssembler assembler;

    /**
     * 建立金鑰保險箱 REST 控制器。
     *
     * @param initializeBarrierUseCase 初始化保險箱 UseCase
     * @param unsealBarrierUseCase     解封保險箱 UseCase
     * @param sealBarrierUseCase       封存保險箱 UseCase
     * @param rekeyBarrierUseCase      更換解封分片 UseCase
     * @param getBarrierStatusUseCase  查詢保險箱狀態 UseCase
     * @param assembler                表現層資源防腐轉換器
     */
    public BarrierController(
            InitializeBarrierUseCase initializeBarrierUseCase,
            UnsealBarrierUseCase unsealBarrierUseCase,
            SealBarrierUseCase sealBarrierUseCase,
            RekeyBarrierUseCase rekeyBarrierUseCase,
            GetBarrierStatusUseCase getBarrierStatusUseCase,
            BarrierResourceAssembler assembler
    ) {
        this.initializeBarrierUseCase = Objects.requireNonNull(initializeBarrierUseCase, "initializeBarrierUseCase must not be null");
        this.unsealBarrierUseCase = Objects.requireNonNull(unsealBarrierUseCase, "unsealBarrierUseCase must not be null");
        this.sealBarrierUseCase = Objects.requireNonNull(sealBarrierUseCase, "sealBarrierUseCase must not be null");
        this.rekeyBarrierUseCase = Objects.requireNonNull(rekeyBarrierUseCase, "rekeyBarrierUseCase must not be null");
        this.getBarrierStatusUseCase = Objects.requireNonNull(getBarrierStatusUseCase, "getBarrierStatusUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢金鑰保險箱目前狀態與解封進度。
     *
     * @return {@code 200 OK} 與 {@link BarrierRetrievedResource}
     */
    @GetMapping("/status")
    @Operation(summary = "查詢保險箱狀態", description = "查詢目前金鑰保險箱初始化、封存鎖定狀態與分片解封進度")
    public ResponseEntity<BarrierRetrievedResource> getStatus() {
        BarrierStatusGottenView view = getBarrierStatusUseCase.getStatus(GetBarrierStatusQuery.current());
        return ResponseEntity.ok(assembler.toRetrievedResource(view));
    }

    /**
     * 初始化金鑰保險箱並一次性回傳解封分片與初始 Root Token。
     *
     * @param resource 初始化請求載體
     * @return {@code 201 Created} 與 {@link BarrierInitializedResource}
     */
    @PostMapping("/initialize")
    @Operation(summary = "初始化保險箱", description = "首次初始化根金鑰與 Shamir 分片配置，一次性回傳解封分片與初始 Root Token")
    public ResponseEntity<BarrierInitializedResource> initialize(
            @RequestBody InitializeBarrierResource resource
    ) {
        InitializeBarrierCommand command = assembler.toInitializeCommand(resource);
        BarrierInitializedResult result = initializeBarrierUseCase.initialize(command);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(assembler.toInitializedResource(result));
    }

    /**
     * 提交單份解封分片以推進保險箱解封。
     *
     * @param resource 解封請求載體
     * @return {@code 200 OK} 與 {@link BarrierUnsealedResource}
     */
    @PostMapping("/unseal")
    @Operation(summary = "提交分片解封", description = "提交單份 Shamir 分片推進解封進度，達門檻後轉為 UNSEALED")
    public ResponseEntity<BarrierUnsealedResource> unseal(
            @RequestBody UnsealBarrierResource resource
    ) {
        UnsealBarrierCommand command = assembler.toUnsealCommand(resource);
        BarrierUnsealedResult result = unsealBarrierUseCase.unseal(command);
        return ResponseEntity.ok(assembler.toUnsealedResource(result));
    }

    /**
     * 封存鎖定金鑰保險箱並聯動清零本地快取。
     *
     * @param resource 選填之封存請求載體
     * @return {@code 200 OK} 與 {@link BarrierSealedResource}
     */
    @PostMapping("/seal")
    @Operation(summary = "緊急封存保險箱", description = "鎖定底層保險箱並同步清零應用程式記憶體快取的所有明文 DEK")
    public ResponseEntity<BarrierSealedResource> seal(
            @RequestBody(required = false) SealBarrierResource resource
    ) {
        SealBarrierCommand command = assembler.toSealCommand(resource);
        BarrierSealedResult result = sealBarrierUseCase.seal(command);
        return ResponseEntity.ok(assembler.toSealedResource(result));
    }

    /**
     * 於已解封狀態下更換保險箱解封分片（Rekey）。
     *
     * @param resource Rekey 請求載體
     * @return {@code 200 OK} 與 {@link BarrierRekeyedResource}
     */
    @PostMapping("/rekey")
    @Operation(summary = "更換解封分片 (Rekey)", description = "於已解封狀態下更換 Shamir 分片並廢止舊分片，不影響既有業務金鑰")
    public ResponseEntity<BarrierRekeyedResource> rekey(
            @RequestBody RekeyBarrierResource resource
    ) {
        RekeyBarrierCommand command = assembler.toRekeyCommand(resource);
        BarrierRekeyedResult result = rekeyBarrierUseCase.rekey(command);
        return ResponseEntity.ok(assembler.toRekeyedResource(result));
    }
}
