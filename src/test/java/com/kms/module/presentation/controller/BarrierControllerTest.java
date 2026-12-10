package com.kms.module.presentation.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.service.barrier.BarrierCommandService;
import com.kms.module.application.service.barrier.BarrierQueryService;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.presentation.advice.KmsExceptionHandler;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link BarrierController} 與 {@link KmsExceptionHandler} REST API 整合測試（MockMvc）。
 */
class BarrierControllerTest {

    private final JsonMapper jsonMapper = JsonMapper.builder().build();

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        InMemoryBarrierProviderAdapter providerAdapter = new InMemoryBarrierProviderAdapter(new InMemoryBarrierStore());
        CaffeineCacheCleanerAdapter cacheCleanerAdapter = new CaffeineCacheCleanerAdapter(
                new ZeroizingCaffeineCache(64, Duration.ofMinutes(5))
        );
        BarrierResultAssembler resultAssembler = new BarrierResultAssembler();
        BarrierCommandService commandService = new BarrierCommandService(
                providerAdapter,
                cacheCleanerAdapter,
                event -> {
                },
                new SystemClockProviderAdapter(),
                resultAssembler,
                false
        );
        BarrierQueryService queryService = new BarrierQueryService(providerAdapter, resultAssembler);

        BarrierResourceAssembler resourceAssembler = new BarrierResourceAssembler();
        BarrierController controller = new BarrierController(
                commandService,
                commandService,
                commandService,
                commandService,
                queryService,
                resourceAssembler
        );
        KmsExceptionHandler exceptionHandler = new KmsExceptionHandler(resourceAssembler);

        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(exceptionHandler)
                .build();
    }

    /**
     * Feature: 金鑰保險箱 REST API 完整生命週期
     * Scenario: 透過 HTTP API 依序執行狀態查詢、初始化、3-of-5 解封、Rekey 與封存
     *   Given 一個剛啟動尚未初始化的 KMS 測試環境
     *   When 依序呼叫 GET /status、POST /initialize、POST /unseal (3 次)、POST /rekey 與 POST /seal
     *   Then 初始查詢回傳 200 OK 且 status=UNINITIALIZED
     *   And 初始化回傳 201 Created 與 5 份分片及初始 Root Token
     *   And 提交第 3 份分片後回傳 200 OK 且 status=UNSEALED
     *   And Rekey 成功回傳 3 份新分片，最終 Seal 回傳 status=SEALED 且 cachesCleared=true
     */
    @Test
    void shouldExecuteFullBarrierLifecycleViaRestApi() throws Exception {
        mockMvc.perform(get("/api/v1/kms/barrier/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UNINITIALIZED"))
                .andExpect(jsonPath("$.initialized").value(false))
                .andExpect(jsonPath("$.sealed").value(true));

        MvcResult initMvcResult = mockMvc.perform(post("/api/v1/kms/barrier/initialize")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":5,\"secretThreshold\":3}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("SEALED"))
                .andExpect(jsonPath("$.unsealShares.length()").value(5))
                .andExpect(jsonPath("$.initialRootToken").isNotEmpty())
                .andReturn();

        JsonNode initJson = jsonMapper.readTree(initMvcResult.getResponse().getContentAsString());
        String share0 = initJson.get("unsealShares").get(0).asString();
        String share1 = initJson.get("unsealShares").get(1).asString();
        String share2 = initJson.get("unsealShares").get(2).asString();

        mockMvc.perform(post("/api/v1/kms/barrier/unseal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyShare\":\"" + share0 + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("SEALED"))
                .andExpect(jsonPath("$.progress").value(1));

        mockMvc.perform(post("/api/v1/kms/barrier/unseal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyShare\":\"" + share1 + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("SEALED"))
                .andExpect(jsonPath("$.progress").value(2));

        mockMvc.perform(post("/api/v1/kms/barrier/unseal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyShare\":\"" + share2 + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UNSEALED"))
                .andExpect(jsonPath("$.progress").value(0));

        mockMvc.perform(post("/api/v1/kms/barrier/rekey")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":3,\"secretThreshold\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UNSEALED"))
                .andExpect(jsonPath("$.newUnsealShares.length()").value(3))
                .andExpect(jsonPath("$.threshold").value(2));

        mockMvc.perform(post("/api/v1/kms/barrier/seal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"emergency-drill\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("SEALED"))
                .andExpect(jsonPath("$.cachesCleared").value(true));
    }

    /**
     * Feature: 金鑰保險箱 REST API 統一例外轉換 (KmsExceptionHandler)
     * Scenario: 針對不同錯誤情境回傳對應之標準 HTTP 狀態碼與 KmsErrorReturnedResource
     *   Given 一個尚未初始化的保險箱
     *   When 依序觸發：不合法參數 (400)、重複初始化 (409)、封存中 Rekey (423) 與偽造分片解封 (400)
     *   Then 皆由 KmsExceptionHandler 攔截並回傳對應 HTTP 狀態碼與標準 errorCode
     */
    @Test
    void shouldMapKmsExceptionsToProperHttpStatusCodes() throws Exception {
        mockMvc.perform(post("/api/v1/kms/barrier/initialize")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":2,\"secretThreshold\":5}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INVALID_ARGUMENT"))
                .andExpect(jsonPath("$.retryable").value(false));

        mockMvc.perform(post("/api/v1/kms/barrier/initialize")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":3,\"secretThreshold\":2}"))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/v1/kms/barrier/initialize")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":3,\"secretThreshold\":2}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("BARRIER_ALREADY_INITIALIZED"));

        mockMvc.perform(post("/api/v1/kms/barrier/rekey")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secretShares\":3,\"secretThreshold\":2}"))
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.errorCode").value("BARRIER_SEALED"));

        mockMvc.perform(post("/api/v1/kms/barrier/unseal")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"keyShare\":\"invalid-share\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INTEGRITY_CHECK_FAILED"));
    }
}
