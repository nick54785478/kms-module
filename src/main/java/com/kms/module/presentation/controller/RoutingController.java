package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.routing.ListCryptoBackendsUseCase;
import com.kms.module.application.port.in.routing.MigrateCiphertextBackendUseCase;
import com.kms.module.application.port.in.routing.SwitchPrimaryBackendUseCase;
import com.kms.module.application.shared.command.routing.MigrateCiphertextBackendCommand;
import com.kms.module.application.shared.command.routing.SwitchPrimaryBackendCommand;
import com.kms.module.application.shared.dto.routing.CiphertextMigratedResult;
import com.kms.module.application.shared.dto.routing.PrimaryBackendSwitchedResult;
import com.kms.module.application.shared.query.routing.ListCryptoBackendsQuery;
import com.kms.module.application.shared.view.routing.CryptoBackendSearchedView;
import com.kms.module.presentation.assembler.RoutingResourceAssembler;
import com.kms.module.presentation.resource.in.routing.MigrateCiphertextBackendResource;
import com.kms.module.presentation.resource.in.routing.SwitchPrimaryBackendResource;
import com.kms.module.presentation.resource.out.routing.CiphertextMigratedResource;
import com.kms.module.presentation.resource.out.routing.CryptoBackendListedResource;
import com.kms.module.presentation.resource.out.routing.PrimaryBackendSwitchedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 多保護等級與跨後端遷移 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 07（Multi-Backend Protection &amp; Migration）全部 3 項 HTTP API 端點：
 * <ul>
 *   <li>{@code GET /api/v1/kms/routing/backends} — 查詢已註冊多後端引擎清單、保護等級與健康探測狀態</li>
 *   <li>{@code PUT /api/v1/kms/routing/primary} — 動態切換主力寫入後端（落實雙讀單寫零停機切換）</li>
 *   <li>{@code POST /api/v1/kms/routing/migrate} — 跨後端密文零停機遷移（自動辨識對稱與信封密文）</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/kms/routing")
@Tag(name = "07. Multi-Backend Routing & Migration", description = "多保護等級後端查詢、雙讀單寫主力引擎切換與跨後端密文遷移 API")
public class RoutingController {

    private final ListCryptoBackendsUseCase listCryptoBackendsUseCase;
    private final SwitchPrimaryBackendUseCase switchPrimaryBackendUseCase;
    private final MigrateCiphertextBackendUseCase migrateCiphertextBackendUseCase;
    private final RoutingResourceAssembler assembler;

    /**
     * 建立多後端路由控制器。
     *
     * @param listCryptoBackendsUseCase       查詢後端引擎清單 UseCase
     * @param switchPrimaryBackendUseCase     切換主力寫入後端 UseCase
     * @param migrateCiphertextBackendUseCase 跨後端密文遷移 UseCase
     * @param assembler                       表現層資源防腐轉換器
     */
    public RoutingController(
            ListCryptoBackendsUseCase listCryptoBackendsUseCase,
            SwitchPrimaryBackendUseCase switchPrimaryBackendUseCase,
            MigrateCiphertextBackendUseCase migrateCiphertextBackendUseCase,
            RoutingResourceAssembler assembler
    ) {
        this.listCryptoBackendsUseCase = Objects.requireNonNull(
                listCryptoBackendsUseCase,
                "listCryptoBackendsUseCase must not be null"
        );
        this.switchPrimaryBackendUseCase = Objects.requireNonNull(
                switchPrimaryBackendUseCase,
                "switchPrimaryBackendUseCase must not be null"
        );
        this.migrateCiphertextBackendUseCase = Objects.requireNonNull(
                migrateCiphertextBackendUseCase,
                "migrateCiphertextBackendUseCase must not be null"
        );
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢目前已註冊之 KMS 後端引擎清單、保護等級與即時健康探測狀態。
     *
     * @param protectionLevel 選填保護等級過濾（{@code SOFTWARE} / {@code HSM} / {@code EXTERNAL}）
     * @return {@code 200 OK} 與 {@link CryptoBackendListedResource}
     */
    @GetMapping("/backends")
    @Operation(
            summary = "查詢已註冊後端引擎清單",
            description = "列出所有已註冊之 KMS 後端（如 openbao、in-memory 或自訂 HSM／Cloud KMS）、主力寫入標記、保護等級與健康狀態"
    )
    public ResponseEntity<CryptoBackendListedResource> listBackends(
            @Parameter(description = "選填保護等級過濾（SOFTWARE / HSM / EXTERNAL）")
            @RequestParam(value = "protectionLevel", required = false) String protectionLevel
    ) {
        ListCryptoBackendsQuery query = assembler.toListQuery(protectionLevel);
        CryptoBackendSearchedView view = listCryptoBackendsUseCase.listBackends(query);
        return ResponseEntity.ok(assembler.toListedResource(view));
    }

    /**
     * 動態切換系統主力寫入後端引擎（並自動清零本地安全快取）。
     *
     * @param resource 切換主力後端請求載體
     * @return {@code 200 OK} 與 {@link PrimaryBackendSwitchedResource}
     */
    @PutMapping("/primary")
    @Operation(
            summary = "切換主力寫入後端引擎",
            description = "執行期無鎖切換主力寫入後端並清零本地快取；既有舊後端密文仍可經雙讀路由正常解密"
    )
    public ResponseEntity<PrimaryBackendSwitchedResource> switchPrimaryBackend(
            @RequestBody SwitchPrimaryBackendResource resource
    ) {
        SwitchPrimaryBackendCommand command = assembler.toSwitchPrimaryCommand(resource);
        PrimaryBackendSwitchedResult result = switchPrimaryBackendUseCase.switchPrimaryBackend(command);
        return ResponseEntity.ok(assembler.toSwitchedResource(result));
    }

    /**
     * 將既有 {@code kms:v1:...} 對稱直接密文或單筆信封密文從來源後端遷移至目標後端引擎。
     *
     * @param resource 跨後端密文遷移請求載體
     * @return {@code 200 OK} 與 {@link CiphertextMigratedResource}
     */
    @PostMapping("/migrate")
    @Operation(
            summary = "跨後端密文零停機遷移",
            description = "自動偵測 kms:v1 密文（對稱或信封）之來源後端，透過雙讀解密並於目標後端與目標金鑰重新封裝，隨即清零記憶體"
    )
    public ResponseEntity<CiphertextMigratedResource> migrateCiphertext(
            @RequestBody MigrateCiphertextBackendResource resource
    ) {
        MigrateCiphertextBackendCommand command = assembler.toMigrateCommand(resource);
        CiphertextMigratedResult result = migrateCiphertextBackendUseCase.migrateCiphertext(command);
        return ResponseEntity.ok(assembler.toMigratedResource(result));
    }
}
