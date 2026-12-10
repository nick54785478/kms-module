package com.kms.module.presentation.advice;

import com.kms.module.application.shared.exception.KmsErrorCode;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.presentation.assembler.BarrierResourceAssembler;
import com.kms.module.presentation.resource.out.KmsErrorReturnedResource;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * KMS 表現層全域例外處理器（Inbound Exception Advice）。
 *
 * <p>將應用層拋出之 {@link KmsException} 精準映射為對應之 HTTP 狀態碼與
 * {@link KmsErrorReturnedResource}，避免洩漏內部堆疊或敏感資訊。
 */
@RestControllerAdvice(basePackages = "com.kms.module.presentation.controller")
public class KmsExceptionHandler {

    private final BarrierResourceAssembler assembler;

    /**
     * 建立 KMS 例外處理器。
     *
     * @param assembler 表現層資源防腐轉換器
     */
    public KmsExceptionHandler(BarrierResourceAssembler assembler) {
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 處理所有 {@link KmsException} 並回傳標準 HTTP 狀態碼與錯誤載體。
     *
     * @param exception KMS 異常
     * @return 標準化 HTTP 錯誤回應
     */
    @ExceptionHandler(KmsException.class)
    public ResponseEntity<KmsErrorReturnedResource> handleKmsException(KmsException exception) {
        HttpStatus status = resolveHttpStatus(exception.getErrorCode());
        return ResponseEntity.status(status).body(assembler.toErrorResource(exception));
    }

    private HttpStatus resolveHttpStatus(KmsErrorCode code) {
        return switch (code) {
            case INVALID_ARGUMENT, INTEGRITY_CHECK_FAILED, PURPOSE_MISMATCH -> HttpStatus.BAD_REQUEST;
            case KEY_NOT_FOUND, PROVIDER_NOT_FOUND -> HttpStatus.NOT_FOUND;
            case BARRIER_ALREADY_INITIALIZED, BARRIER_UNINITIALIZED, KEY_ALREADY_EXISTS, KEY_VERSION_UNUSABLE ->
                    HttpStatus.CONFLICT;
            case BARRIER_SEALED -> HttpStatus.LOCKED;
            case ENGINE_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            case AUDIT_HOOK_FAILED -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }
}
