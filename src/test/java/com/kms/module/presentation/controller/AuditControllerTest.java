package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.AuditResultAssembler;
import com.kms.module.application.service.audit.AuditQueryService;
import com.kms.module.application.shared.dto.audit.AuditCategory;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.dto.audit.AuditOutcome;
import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.infrastructure.adapter.audit.HashChainAuditTrailRepositoryAdapter;
import com.kms.module.infrastructure.audit.HashChainAuditStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.AuditResourceAssembler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * {@link AuditController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class AuditControllerTest {

    private HashChainAuditStore store;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        this.store = new HashChainAuditStore(500);
        HashChainAuditTrailRepositoryAdapter repoAdapter = new HashChainAuditTrailRepositoryAdapter(store);
        AuditQueryService queryService = new AuditQueryService(repoAdapter, new AuditResultAssembler());
        AuditController controller = new AuditController(
                queryService,
                queryService,
                queryService,
                new AuditResourceAssembler()
        );
        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new KmsExceptionHandler(new BarrierResourceAssembler()))
                .build();
    }

    /**
     * Feature: 安全稽核追蹤與防竄改驗證 REST API
     * Scenario: 透過 HTTP API 查詢稽核事件、驗證 SHA-256 雜湊鏈完整性、讀取觀測指標並攔截非法分類參數
     *   Given 雜湊鏈儲存庫已寫入成功（含 cacheHit=true）與失敗兩筆稽核事件
     *   When 依序呼叫 GET /audit/events、POST /audit/verify 與 GET /audit/metrics
     *   Then 三支端點皆回傳 200 OK，雜湊鏈驗證 valid=true，指標正確統計快取命中率與錯誤分佈
     *   And 傳入非法 category 參數時回傳 400 Bad Request 與 INVALID_ARGUMENT
     */
    @Test
    void shouldQueryVerifyAndInspectAuditMetricsViaRestApi() throws Exception {
        store.append(new AuditEventRecord(
                UUID.randomUUID().toString(),
                AuditCategory.DATA_ACCESS,
                "envelope.seal",
                "keys/orders-payment-kek",
                1,
                "openbao",
                true,
                AuditOutcome.SUCCESS,
                null,
                1L,
                1_700_000_001_000L
        ));
        store.append(new AuditEventRecord(
                UUID.randomUUID().toString(),
                AuditCategory.DATA_ACCESS,
                "crypto.decrypt",
                "keys/orders-payment-kek",
                1,
                "openbao",
                false,
                AuditOutcome.FAILURE,
                KmsErrorCode.INTEGRITY_CHECK_FAILED,
                3L,
                1_700_000_002_000L
        ));

        mockMvc.perform(get("/api/v1/kms/audit/events").param("cacheHit", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalReturned").value(1))
                .andExpect(jsonPath("$.latestSequence").value(2))
                .andExpect(jsonPath("$.entries[0].operation").value("envelope.seal"))
                .andExpect(jsonPath("$.entries[0].cacheHit").value(true))
                .andExpect(jsonPath("$.entries[0].entryHash").isNotEmpty());

        mockMvc.perform(post("/api/v1/kms/audit/verify"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.verifiedCount").value(2))
                .andExpect(jsonPath("$.firstBrokenSequence").doesNotExist());

        mockMvc.perform(get("/api/v1/kms/audit/metrics"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalOperations").value(2))
                .andExpect(jsonPath("$.successCount").value(1))
                .andExpect(jsonPath("$.failureCount").value(1))
                .andExpect(jsonPath("$.cacheHitCount").value(1))
                .andExpect(jsonPath("$.cacheHitRatio").value(0.5))
                .andExpect(jsonPath("$.errorCodeCounts.INTEGRITY_CHECK_FAILED").value(1));

        mockMvc.perform(get("/api/v1/kms/audit/events").param("category", "UNKNOWN_CAT"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INVALID_ARGUMENT"));
    }
}
