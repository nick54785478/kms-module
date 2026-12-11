package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.crypto.DecryptDataUseCase;
import com.kms.module.application.port.in.crypto.EncryptDataUseCase;
import com.kms.module.application.port.in.crypto.RewrapCiphertextUseCase;
import com.kms.module.application.shared.command.crypto.DecryptDataCommand;
import com.kms.module.application.shared.command.crypto.EncryptDataCommand;
import com.kms.module.application.shared.command.crypto.RewrapCiphertextCommand;
import com.kms.module.application.shared.dto.crypto.CiphertextRewrappedResult;
import com.kms.module.application.shared.dto.crypto.DataDecryptedResult;
import com.kms.module.application.shared.dto.crypto.DataEncryptedResult;
import com.kms.module.presentation.assembler.SymmetricCryptoResourceAssembler;
import com.kms.module.presentation.resource.in.crypto.DecryptDataResource;
import com.kms.module.presentation.resource.in.crypto.EncryptDataResource;
import com.kms.module.presentation.resource.in.crypto.RewrapCiphertextResource;
import com.kms.module.presentation.resource.out.crypto.CiphertextRewrappedResource;
import com.kms.module.presentation.resource.out.crypto.DataDecryptedResource;
import com.kms.module.presentation.resource.out.crypto.DataEncryptedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Objects;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 對稱加解密與無明文重加密 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 03（Symmetric Encryption &amp; Rewrap）之 HTTP API 端點，
 * 僅依賴應用層 Inbound UseCase 介面與 {@link SymmetricCryptoResourceAssembler}。
 */
@RestController
@RequestMapping("/api/v1/kms/crypto")
@Tag(name = "03. Symmetric Encryption & Rewrap", description = "小型敏感資料直接對稱 AEAD 加解密、AAD 上下文防替換與無明文版本升級 API")
public class SymmetricCryptoController {

    private final EncryptDataUseCase encryptDataUseCase;
    private final DecryptDataUseCase decryptDataUseCase;
    private final RewrapCiphertextUseCase rewrapCiphertextUseCase;
    private final SymmetricCryptoResourceAssembler assembler;

    /**
     * 建立對稱加解密 REST 控制器。
     *
     * @param encryptDataUseCase      直接對稱加密 UseCase
     * @param decryptDataUseCase      直接對稱解密 UseCase
     * @param rewrapCiphertextUseCase 無明文重加密 UseCase
     * @param assembler               表現層資源防腐轉換器
     */
    public SymmetricCryptoController(
            EncryptDataUseCase encryptDataUseCase,
            DecryptDataUseCase decryptDataUseCase,
            RewrapCiphertextUseCase rewrapCiphertextUseCase,
            SymmetricCryptoResourceAssembler assembler
    ) {
        this.encryptDataUseCase = Objects.requireNonNull(encryptDataUseCase, "encryptDataUseCase must not be null");
        this.decryptDataUseCase = Objects.requireNonNull(decryptDataUseCase, "decryptDataUseCase must not be null");
        this.rewrapCiphertextUseCase = Objects.requireNonNull(rewrapCiphertextUseCase, "rewrapCiphertextUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 執行小型敏感資料（{@code <= 64 KiB}）之直接對稱 AEAD 加密並輸出 {@code kms:v1:...} 標準密文。
     *
     * @param resource 加密請求載體
     * @return {@code 200 OK} 與 {@link DataEncryptedResource}
     */
    @PostMapping("/encrypt")
    @Operation(summary = "直接對稱加密", description = "對 <= 64 KiB 明文執行對稱 AEAD 加密並綁定 AAD，回傳廠商無關 kms:v1:... 標準密文")
    public ResponseEntity<DataEncryptedResource> encrypt(@RequestBody EncryptDataResource resource) {
        EncryptDataCommand command = assembler.toEncryptCommand(resource);
        try {
            DataEncryptedResult result = encryptDataUseCase.encrypt(command);
            return ResponseEntity.ok(assembler.toEncryptedResource(result));
        } finally {
            command.plaintext().zeroize();
        }
    }

    /**
     * 驗證完整性與 AAD 後解密 {@code kms:v1:...} 標準密文。
     *
     * @param resource 解密請求載體
     * @return {@code 200 OK} 與 {@link DataDecryptedResource}
     */
    @PostMapping("/decrypt")
    @Operation(summary = "直接對稱解密", description = "解析 kms:v1:... 標準密文並驗證 AAD 與完整性標籤，還原 Base64 明文")
    public ResponseEntity<DataDecryptedResource> decrypt(@RequestBody DecryptDataResource resource) {
        DecryptDataCommand command = assembler.toDecryptCommand(resource);
        DataDecryptedResult result = decryptDataUseCase.decrypt(command);
        return ResponseEntity.ok(assembler.toDecryptedResource(result));
    }

    /**
     * 將舊版密文無明文升級至最新金鑰版本，或遷移至指定目標金鑰。
     *
     * @param resource 重加密請求載體
     * @return {@code 200 OK} 與 {@link CiphertextRewrappedResource}
     */
    @PostMapping("/rewrap")
    @Operation(summary = "無明文密文版本升級 (Rewrap)", description = "同金鑰升級直接委派 OpenBao /rewrap 全程零明文離開引擎；指定不同 targetKeyRef 則執行受控跨金鑰遷移")
    public ResponseEntity<CiphertextRewrappedResource> rewrap(@RequestBody RewrapCiphertextResource resource) {
        RewrapCiphertextCommand command = assembler.toRewrapCommand(resource);
        CiphertextRewrappedResult result = rewrapCiphertextUseCase.rewrap(command);
        return ResponseEntity.ok(assembler.toRewrappedResource(result));
    }
}
