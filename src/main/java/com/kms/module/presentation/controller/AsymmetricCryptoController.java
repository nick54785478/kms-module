package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.asymmetric.DecryptAsymmetricDataUseCase;
import com.kms.module.application.port.in.asymmetric.GetPublicKeyUseCase;
import com.kms.module.application.port.in.asymmetric.SignDataUseCase;
import com.kms.module.application.port.in.asymmetric.VerifySignatureUseCase;
import com.kms.module.application.shared.command.asymmetric.DecryptAsymmetricDataCommand;
import com.kms.module.application.shared.command.asymmetric.SignDataCommand;
import com.kms.module.application.shared.command.asymmetric.VerifySignatureCommand;
import com.kms.module.application.shared.dto.asymmetric.AsymmetricDataDecryptedResult;
import com.kms.module.application.shared.dto.asymmetric.DataSignedResult;
import com.kms.module.application.shared.dto.asymmetric.SignatureVerifiedResult;
import com.kms.module.application.shared.query.asymmetric.GetPublicKeyQuery;
import com.kms.module.application.shared.view.asymmetric.PublicKeyGottenView;
import com.kms.module.presentation.assembler.AsymmetricCryptoResourceAssembler;
import com.kms.module.presentation.resource.in.asymmetric.DecryptAsymmetricDataResource;
import com.kms.module.presentation.resource.in.asymmetric.SignDataResource;
import com.kms.module.presentation.resource.in.asymmetric.VerifySignatureResource;
import com.kms.module.presentation.resource.out.asymmetric.AsymmetricDataDecryptedResource;
import com.kms.module.presentation.resource.out.asymmetric.DataSignedResource;
import com.kms.module.presentation.resource.out.asymmetric.PublicKeyRetrievedResource;
import com.kms.module.presentation.resource.out.asymmetric.SignatureVerifiedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 非對稱加密、數位簽章與公鑰管理 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 05（Asymmetric Crypto &amp; Signing）全部 4 支 HTTP API 端點，
 * 僅依賴應用層 Inbound UseCase 介面與 {@link AsymmetricCryptoResourceAssembler}。
 */
@RestController
@RequestMapping("/api/v1/kms/asymmetric")
@Tag(name = "05. Asymmetric Crypto & Signing", description = "私鑰不落地數位簽章、本地 Caffeine 公鑰快取高速驗章、X.509 公鑰匯出與 RSA-OAEP 非對稱解密 API")
public class AsymmetricCryptoController {

    private final SignDataUseCase signDataUseCase;
    private final VerifySignatureUseCase verifySignatureUseCase;
    private final GetPublicKeyUseCase getPublicKeyUseCase;
    private final DecryptAsymmetricDataUseCase decryptAsymmetricDataUseCase;
    private final AsymmetricCryptoResourceAssembler assembler;

    /**
     * 建立非對稱加密與簽章 REST 控制器。
     *
     * @param signDataUseCase              數位簽章 UseCase
     * @param verifySignatureUseCase       本地公鑰快取驗章 UseCase
     * @param getPublicKeyUseCase          標準化公鑰匯出 UseCase
     * @param decryptAsymmetricDataUseCase 非對稱私鑰解密 UseCase
     * @param assembler                    表現層資源防腐轉換器
     */
    public AsymmetricCryptoController(
            SignDataUseCase signDataUseCase,
            VerifySignatureUseCase verifySignatureUseCase,
            GetPublicKeyUseCase getPublicKeyUseCase,
            DecryptAsymmetricDataUseCase decryptAsymmetricDataUseCase,
            AsymmetricCryptoResourceAssembler assembler
    ) {
        this.signDataUseCase = Objects.requireNonNull(signDataUseCase, "signDataUseCase must not be null");
        this.verifySignatureUseCase = Objects.requireNonNull(verifySignatureUseCase, "verifySignatureUseCase must not be null");
        this.getPublicKeyUseCase = Objects.requireNonNull(getPublicKeyUseCase, "getPublicKeyUseCase must not be null");
        this.decryptAsymmetricDataUseCase = Objects.requireNonNull(decryptAsymmetricDataUseCase, "decryptAsymmetricDataUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 使用底層私鑰執行數位簽章（支援 Ed25519、ECDSA P-256、RSA-PSS 2048）。
     *
     * @param resource 簽章請求載體
     * @return {@code 200 OK} 與 {@link DataSignedResource}
     */
    @PostMapping("/sign")
    @Operation(summary = "非對稱數位簽章 (Sign)", description = "私鑰全程不離開 OpenBao／安全引擎執行簽章，支援 ED25519、EC_P256_SHA256 與 RSA_PSS_2048_SHA256")
    public ResponseEntity<DataSignedResource> sign(@RequestBody SignDataResource resource) {
        SignDataCommand command = assembler.toSignCommand(resource);
        DataSignedResult result = signDataUseCase.sign(command);
        return ResponseEntity.ok(assembler.toSignedResource(result));
    }

    /**
     * 優先以本地 Caffeine 公鑰快取進行高速數位簽章驗證。
     *
     * @param resource 驗章請求載體
     * @return {@code 200 OK} 與 {@link SignatureVerifiedResource}
     */
    @PostMapping("/verify")
    @Operation(summary = "公鑰快取高速驗章 (Verify)", description = "命中本地 Caffeine 公鑰快取時直接在 JVM 本地完成 JCA 驗章（零遠端網路 RTT）")
    public ResponseEntity<SignatureVerifiedResource> verify(@RequestBody VerifySignatureResource resource) {
        VerifySignatureCommand command = assembler.toVerifyCommand(resource);
        SignatureVerifiedResult result = verifySignatureUseCase.verify(command);
        return ResponseEntity.ok(assembler.toVerifiedResource(result));
    }

    /**
     * 匯出指定版本（或最新版本）之標準 X.509 SPKI PEM 與 DER 公鑰。
     *
     * @param keyRef 非對稱金鑰路徑（可含版本號，如 {@code keys/orders-invoice-sign/versions/1}）
     * @return {@code 200 OK} 與 {@link PublicKeyRetrievedResource}
     */
    @GetMapping("/public-key")
    @Operation(summary = "匯出標準 X.509 公鑰 (GetPublicKey)", description = "回傳標準 X.509 PEM 與 DER（自動正規化 OpenBao Ed25519 原始公鑰），供外部 OpenSSL / JWT 獨立驗章")
    public ResponseEntity<PublicKeyRetrievedResource> getPublicKey(
            @Parameter(description = "非對稱金鑰路徑，例如 keys/orders-invoice-sign 或 keys/orders-invoice-sign/versions/1", required = true)
            @RequestParam("keyRef") String keyRef
    ) {
        GetPublicKeyQuery query = assembler.toPublicKeyQuery(keyRef);
        PublicKeyGottenView view = getPublicKeyUseCase.getPublicKey(query);
        return ResponseEntity.ok(assembler.toPublicKeyResource(view));
    }

    /**
     * 使用底層 RSA-OAEP-2048-SHA256 私鑰解密外部客戶端以公鑰加密之機密資料。
     *
     * @param resource 非對稱解密請求載體
     * @return {@code 200 OK} 與 {@link AsymmetricDataDecryptedResource}
     */
    @PostMapping("/decrypt")
    @Operation(summary = "非對稱私鑰解密 (RSA-OAEP Decrypt)", description = "使用 RSA_OAEP_2048_SHA256 私鑰於安全邊界內解開密文，禁止對簽章金鑰呼叫")
    public ResponseEntity<AsymmetricDataDecryptedResource> asymmetricDecrypt(
            @RequestBody DecryptAsymmetricDataResource resource
    ) {
        DecryptAsymmetricDataCommand command = assembler.toDecryptCommand(resource);
        AsymmetricDataDecryptedResult result = decryptAsymmetricDataUseCase.asymmetricDecrypt(command);
        return ResponseEntity.ok(assembler.toDecryptedResource(result));
    }
}
