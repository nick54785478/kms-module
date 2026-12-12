package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.audit.GetAuditMetricsUseCase;
import com.kms.module.application.port.in.audit.ListAuditEventsUseCase;
import com.kms.module.application.port.in.audit.VerifyAuditChainUseCase;
import com.kms.module.application.shared.query.audit.GetAuditMetricsQuery;
import com.kms.module.application.shared.query.audit.ListAuditEventsQuery;
import com.kms.module.application.shared.query.audit.VerifyAuditChainQuery;
import com.kms.module.application.shared.view.audit.AuditChainVerifiedView;
import com.kms.module.application.shared.view.audit.AuditMetricsGottenView;
import com.kms.module.application.shared.view.audit.AuditTrailSearchedView;
import com.kms.module.presentation.assembler.AuditResourceAssembler;
import com.kms.module.presentation.resource.out.audit.AuditChainVerifiedResource;
import com.kms.module.presentation.resource.out.audit.AuditMetricsRetrievedResource;
import com.kms.module.presentation.resource.out.audit.AuditTrailListedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 安全稽核追蹤、防竄改雜湊鏈驗證與營運觀測指標 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 08（Security Audit Trail）全部 3 項 HTTP API 端點：
 * <ul>
 *   <li>{@code GET /api/v1/kms/audit/events} — 查詢近期脫敏稽核事件雜湊鏈（含本地快取命中 {@code cacheHit=true}）</li>
 *   <li>{@code POST /api/v1/kms/audit/verify} — 即時逐筆重算 SHA-256 驗證雜湊鏈防竄改完整性</li>
 *   <li>{@code GET /api/v1/kms/audit/metrics} — 查詢總操作數、本地快取命中率與操作／錯誤碼分佈統計</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/kms/audit")
@Tag(name = "08. Security Audit & Hash Chain", description = "脫敏稽核雜湊鏈查詢、SHA-256 防竄改完整性驗證與快取命中率觀測指標 API")
public class AuditController {

    private final ListAuditEventsUseCase listAuditEventsUseCase;
    private final VerifyAuditChainUseCase verifyAuditChainUseCase;
    private final GetAuditMetricsUseCase getAuditMetricsUseCase;
    private final AuditResourceAssembler assembler;

    /**
     * 建立安全稽核 REST 控制器。
     *
     * @param listAuditEventsUseCase  查詢稽核事件 UseCase
     * @param verifyAuditChainUseCase 驗證雜湊鏈完整性 UseCase
     * @param getAuditMetricsUseCase  查詢營運觀測指標 UseCase
     * @param assembler               稽核表現層資源防腐轉換器
     */
    public AuditController(
            ListAuditEventsUseCase listAuditEventsUseCase,
            VerifyAuditChainUseCase verifyAuditChainUseCase,
            GetAuditMetricsUseCase getAuditMetricsUseCase,
            AuditResourceAssembler assembler
    ) {
        this.listAuditEventsUseCase = Objects.requireNonNull(
                listAuditEventsUseCase,
                "listAuditEventsUseCase must not be null"
        );
        this.verifyAuditChainUseCase = Objects.requireNonNull(
                verifyAuditChainUseCase,
                "verifyAuditChainUseCase must not be null"
        );
        this.getAuditMetricsUseCase = Objects.requireNonNull(
                getAuditMetricsUseCase,
                "getAuditMetricsUseCase must not be null"
        );
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 查詢近期白名單脫敏稽核雜湊鏈紀錄（依序號由最新到最舊排序）。
     *
     * @param category  選填分類過濾（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
     * @param operation 選填操作名稱過濾（例如 {@code envelope.seal}）
     * @param keyRef    選填邏輯金鑰路徑過濾
     * @param outcome   選填執行結果過濾（{@code SUCCESS} 或 {@code FAILURE}）
     * @param cacheHit  選填本地快取命中過濾（{@code true} / {@code false}）
     * @param limit     選填筆數上限（預設 50，最大 500）
     * @return {@code 200 OK} 與 {@link AuditTrailListedResource}
     */
    @GetMapping("/events")
    @Operation(
            summary = "查詢稽核雜湊鏈事件紀錄",
            description = "依分類、操作、金鑰路徑、結果或 cacheHit 查詢近期脫敏稽核紀錄（每筆皆附 prevHash 與 entryHash，絕不含明文或密文）"
    )
    public ResponseEntity<AuditTrailListedResource> listAuditEvents(
            @Parameter(description = "選填雙軌分類（ADMIN_ACTIVITY / DATA_ACCESS）")
            @RequestParam(value = "category", required = false) String category,
            @Parameter(description = "選填操作名稱，例如 envelope.seal、key.rotate")
            @RequestParam(value = "operation", required = false) String operation,
            @Parameter(description = "選填邏輯金鑰路徑，例如 keys/orders-payment-kek")
            @RequestParam(value = "keyRef", required = false) String keyRef,
            @Parameter(description = "選填執行結果（SUCCESS / FAILURE）")
            @RequestParam(value = "outcome", required = false) String outcome,
            @Parameter(description = "選填是否僅查本地快取命中（true / false）")
            @RequestParam(value = "cacheHit", required = false) Boolean cacheHit,
            @Parameter(description = "選填回傳筆數上限（1~500，預設 50）")
            @RequestParam(value = "limit", required = false) Integer limit
    ) {
        ListAuditEventsQuery query = assembler.toListQuery(category, operation, keyRef, outcome, cacheHit, limit);
        AuditTrailSearchedView view = listAuditEventsUseCase.listEvents(query);
        return ResponseEntity.ok(assembler.toListedResource(view));
    }

    /**
     * 即時驗證整條稽核雜湊鏈之防竄改完整性。
     *
     * @return {@code 200 OK} 與 {@link AuditChainVerifiedResource}
     */
    @PostMapping("/verify")
    @Operation(
            summary = "驗證稽核雜湊鏈完整性",
            description = "從創世紀錄起逐筆重新計算 SHA-256 雜湊鏈，即時偵測任何竄改、刪行或斷鏈"
    )
    public ResponseEntity<AuditChainVerifiedResource> verifyAuditChain() {
        AuditChainVerifiedView view = verifyAuditChainUseCase.verifyChain(new VerifyAuditChainQuery());
        return ResponseEntity.ok(assembler.toVerifiedResource(view));
    }

    /**
     * 查詢 KMS 操作稽核與本地快取命中率觀測指標摘要。
     *
     * @return {@code 200 OK} 與 {@link AuditMetricsRetrievedResource}
     */
    @GetMapping("/metrics")
    @Operation(
            summary = "查詢稽核與快取觀測指標",
            description = "回傳總操作數、成功／失敗次數、本地 DEK／公鑰快取命中率（cacheHitRatio）與各操作／錯誤碼累計分佈"
    )
    public ResponseEntity<AuditMetricsRetrievedResource> getAuditMetrics() {
        AuditMetricsGottenView view = getAuditMetricsUseCase.getMetrics(new GetAuditMetricsQuery());
        return ResponseEntity.ok(assembler.toMetricsResource(view));
    }
}
