package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.mac.GenerateRandomBytesUseCase;
import com.kms.module.application.port.in.mac.SignMacUseCase;
import com.kms.module.application.port.in.mac.VerifyMacUseCase;
import com.kms.module.application.shared.command.mac.GenerateRandomBytesCommand;
import com.kms.module.application.shared.command.mac.SignMacCommand;
import com.kms.module.application.shared.command.mac.VerifyMacCommand;
import com.kms.module.application.shared.dto.mac.MacSignedResult;
import com.kms.module.application.shared.dto.mac.MacVerifiedResult;
import com.kms.module.application.shared.dto.mac.RandomBytesGeneratedResult;
import com.kms.module.presentation.assembler.MacAndRandomResourceAssembler;
import com.kms.module.presentation.resource.in.mac.GenerateRandomBytesResource;
import com.kms.module.presentation.resource.in.mac.SignMacResource;
import com.kms.module.presentation.resource.in.mac.VerifyMacResource;
import com.kms.module.presentation.resource.out.mac.MacSignedResource;
import com.kms.module.presentation.resource.out.mac.MacVerifiedResource;
import com.kms.module.presentation.resource.out.mac.RandomBytesGeneratedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 訊息驗證碼（HMAC）與安全隨機數 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 06（MAC &amp; Randomness）之 HTTP API 端點，僅依賴應用層 Inbound UseCase 介面與
 * {@link MacAndRandomResourceAssembler}。
 */
@RestController
@RequestMapping("/api/v1/kms")
@Tag(name = "06. MAC & Randomness", description = "HMAC-SHA256/512 計算、常數時間驗證（盲索引／Webhook 驗簽）與密碼學安全隨機數 API")
public class MacAndRandomController {

    private final SignMacUseCase signMacUseCase;
    private final VerifyMacUseCase verifyMacUseCase;
    private final GenerateRandomBytesUseCase generateRandomBytesUseCase;
    private final MacAndRandomResourceAssembler assembler;

    /**
     * 建立訊息驗證碼與安全隨機數 REST 控制器。
     *
     * @param signMacUseCase             HMAC 計算 UseCase
     * @param verifyMacUseCase           HMAC 驗證 UseCase
     * @param generateRandomBytesUseCase 安全隨機數產生 UseCase
     * @param assembler                  表現層資源防腐轉換器
     */
    public MacAndRandomController(
            SignMacUseCase signMacUseCase,
            VerifyMacUseCase verifyMacUseCase,
            GenerateRandomBytesUseCase generateRandomBytesUseCase,
            MacAndRandomResourceAssembler assembler
    ) {
        this.signMacUseCase = Objects.requireNonNull(signMacUseCase, "signMacUseCase must not be null");
        this.verifyMacUseCase = Objects.requireNonNull(verifyMacUseCase, "verifyMacUseCase must not be null");
        this.generateRandomBytesUseCase = Objects.requireNonNull(generateRandomBytesUseCase, "generateRandomBytesUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 使用指定 HMAC 金鑰計算訊息驗證碼（支援 {@code HMAC_SHA256} 與 {@code HMAC_SHA512}）。
     *
     * @param resource HMAC 計算請求載體
     * @return {@code 200 OK} 與 {@link MacSignedResource}
     */
    @PostMapping("/mac/sign")
    @Operation(summary = "計算 HMAC 驗證碼", description = "由底層安全引擎計算 HMAC-SHA256 / HMAC-SHA512（適用 Webhook 簽章與盲索引）")
    public ResponseEntity<MacSignedResource> macSign(@RequestBody SignMacResource resource) {
        SignMacCommand command = assembler.toSignMacCommand(resource);
        MacSignedResult result = signMacUseCase.macSign(command);
        return ResponseEntity.ok(assembler.toMacSignedResource(result));
    }

    /**
     * 以常數時間比對驗證資料與 HMAC 標籤。
     *
     * @param resource HMAC 驗證請求載體
     * @return {@code 200 OK} 與 {@link MacVerifiedResource}
     */
    @PostMapping("/mac/verify")
    @Operation(summary = "驗證 HMAC 驗證碼", description = "以常數時間比對驗證資料與 MAC 標籤，支援輪換後指定版本路徑驗證歷史 MAC")
    public ResponseEntity<MacVerifiedResource> macVerify(@RequestBody VerifyMacResource resource) {
        VerifyMacCommand command = assembler.toVerifyMacCommand(resource);
        MacVerifiedResult result = verifyMacUseCase.macVerify(command);
        return ResponseEntity.ok(assembler.toMacVerifiedResource(result));
    }

    /**
     * 產生指定長度（8 ～ 1024 bytes）之密碼學安全隨機位元組。
     *
     * @param resource 隨機數產生請求載體
     * @return {@code 200 OK} 與 {@link RandomBytesGeneratedResource}
     */
    @PostMapping("/random/bytes")
    @Operation(summary = "產生密碼學安全隨機數", description = "向底層 CSPRNG / HSM 熵源產生 8~1024 bytes 高熵安全隨機數")
    public ResponseEntity<RandomBytesGeneratedResource> generateRandomBytes(
            @RequestBody GenerateRandomBytesResource resource
    ) {
        GenerateRandomBytesCommand command = assembler.toGenerateRandomCommand(resource);
        RandomBytesGeneratedResult result = generateRandomBytesUseCase.generateRandomBytes(command);
        return ResponseEntity.ok(assembler.toRandomBytesResource(result));
    }
}
