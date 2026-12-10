package com.kms.module.presentation.assembler;

import com.kms.module.application.shared.command.barrier.InitializeBarrierCommand;
import com.kms.module.application.shared.command.barrier.RekeyBarrierCommand;
import com.kms.module.application.shared.command.barrier.SealBarrierCommand;
import com.kms.module.application.shared.command.barrier.UnsealBarrierCommand;
import com.kms.module.application.shared.dto.barrier.BarrierInitializedResult;
import com.kms.module.application.shared.dto.barrier.BarrierRekeyedResult;
import com.kms.module.application.shared.dto.barrier.BarrierSealedResult;
import com.kms.module.application.shared.dto.barrier.BarrierUnsealedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.application.shared.exception.KmsException;
import com.kms.module.application.shared.security.SecretBytes;
import com.kms.module.application.shared.view.barrier.BarrierStatusGottenView;
import com.kms.module.presentation.resource.in.InitializeBarrierResource;
import com.kms.module.presentation.resource.in.RekeyBarrierResource;
import com.kms.module.presentation.resource.in.SealBarrierResource;
import com.kms.module.presentation.resource.in.UnsealBarrierResource;
import com.kms.module.presentation.resource.out.BarrierInitializedResource;
import com.kms.module.presentation.resource.out.BarrierRekeyedResource;
import com.kms.module.presentation.resource.out.BarrierRetrievedResource;
import com.kms.module.presentation.resource.out.BarrierSealedResource;
import com.kms.module.presentation.resource.out.BarrierUnsealedResource;
import com.kms.module.presentation.resource.out.KmsErrorReturnedResource;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 表現層與應用層防腐轉換器（Anti-Corruption Layer Assembler）。
 *
 * <p>集中負責將 REST Request Resource 轉換為 Application Command，以及將 Application Result DTO
 * 轉換為 REST Response Resource；同時確保一次性回傳的 {@link SecretBytes} 轉出字串後立即清零記憶體。
 */
public class BarrierResourceAssembler {

    /**
     * 將初始化請求資源轉換為 {@link InitializeBarrierCommand}。
     *
     * @param resource 初始化請求載體
     * @return 初始化命令
     */
    public InitializeBarrierCommand toInitializeCommand(InitializeBarrierResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Initialize request body must not be null");
        }
        return new InitializeBarrierCommand(resource.secretShares(), resource.secretThreshold());
    }

    /**
     * 將解封請求資源轉換為 {@link UnsealBarrierCommand}。
     *
     * @param resource 解封請求載體
     * @return 解封命令（內含 {@link SecretBytes} 封裝之分片）
     */
    public UnsealBarrierCommand toUnsealCommand(UnsealBarrierResource resource) {
        if (resource == null || resource.keyShare() == null || resource.keyShare().isBlank()) {
            throw new InvalidKmsArgumentException("keyShare must not be null or blank");
        }
        return new UnsealBarrierCommand(SecretBytes.fromUtf8(resource.keyShare()));
    }

    /**
     * 將封存請求資源轉換為 {@link SealBarrierCommand}。
     *
     * @param resource 封存請求載體（可為 {@code null}）
     * @return 封存命令
     */
    public SealBarrierCommand toSealCommand(SealBarrierResource resource) {
        if (resource == null || resource.reason() == null || resource.reason().isBlank()) {
            return SealBarrierCommand.now();
        }
        return new SealBarrierCommand(resource.reason());
    }

    /**
     * 將 Rekey 請求資源轉換為 {@link RekeyBarrierCommand}。
     *
     * @param resource Rekey 請求載體
     * @return Rekey 命令
     */
    public RekeyBarrierCommand toRekeyCommand(RekeyBarrierResource resource) {
        if (resource == null) {
            throw new InvalidKmsArgumentException("Rekey request body must not be null");
        }
        return new RekeyBarrierCommand(resource.secretShares(), resource.secretThreshold());
    }

    /**
     * 將初始化結果 DTO 轉換為 {@link BarrierInitializedResource}，並清零原始 {@link SecretBytes}。
     *
     * @param result 應用層初始化結果 DTO
     * @return 初始化回應載體
     */
    public BarrierInitializedResource toInitializedResource(BarrierInitializedResult result) {
        Objects.requireNonNull(result, "result must not be null");
        List<String> shares = extractAndZeroizeAll(result.unsealShares());
        String rootToken = extractAndZeroize(result.initialRootToken());
        return new BarrierInitializedResource(result.status().name(), shares, rootToken);
    }

    /**
     * 將解封結果 DTO 轉換為 {@link BarrierUnsealedResource}。
     *
     * @param result 應用層解封結果 DTO
     * @return 解封回應載體
     */
    public BarrierUnsealedResource toUnsealedResource(BarrierUnsealedResult result) {
        Objects.requireNonNull(result, "result must not be null");
        return new BarrierUnsealedResource(
                result.status().name(),
                result.progress(),
                result.threshold(),
                result.totalShares()
        );
    }

    /**
     * 將封存結果 DTO 轉換為 {@link BarrierSealedResource}。
     *
     * @param result 應用層封存結果 DTO
     * @return 封存回應載體
     */
    public BarrierSealedResource toSealedResource(BarrierSealedResult result) {
        Objects.requireNonNull(result, "result must not be null");
        return new BarrierSealedResource(result.status().name(), result.cachesCleared());
    }

    /**
     * 將 Rekey 結果 DTO 轉換為 {@link BarrierRekeyedResource}，並清零原始 {@link SecretBytes}。
     *
     * @param result 應用層 Rekey 結果 DTO
     * @return Rekey 回應載體
     */
    public BarrierRekeyedResource toRekeyedResource(BarrierRekeyedResult result) {
        Objects.requireNonNull(result, "result must not be null");
        List<String> newShares = extractAndZeroizeAll(result.newUnsealShares());
        return new BarrierRekeyedResource(
                result.status().name(),
                newShares,
                result.threshold(),
                result.totalShares()
        );
    }

    /**
     * 將保險箱狀態查詢投影視圖轉換為 {@link BarrierRetrievedResource}。
     *
     * @param view 應用層狀態投影視圖
     * @return 狀態回應載體
     */
    public BarrierRetrievedResource toRetrievedResource(BarrierStatusGottenView view) {
        Objects.requireNonNull(view, "view must not be null");
        return new BarrierRetrievedResource(
                view.status().name(),
                view.initialized(),
                view.sealed(),
                view.progress(),
                view.threshold(),
                view.totalShares()
        );
    }

    /**
     * 將 {@link KmsException} 轉換為統一錯誤回應載體 {@link KmsErrorReturnedResource}。
     *
     * @param exception KMS 異常
     * @return 錯誤回應載體
     */
    public KmsErrorReturnedResource toErrorResource(KmsException exception) {
        Objects.requireNonNull(exception, "exception must not be null");
        return new KmsErrorReturnedResource(
                exception.getErrorCode().name(),
                exception.getMessage(),
                exception.isRetryable()
        );
    }

    private List<String> extractAndZeroizeAll(List<SecretBytes> secrets) {
        List<String> values = new ArrayList<>(secrets.size());
        for (SecretBytes secret : secrets) {
            values.add(extractAndZeroize(secret));
        }
        return List.copyOf(values);
    }

    private String extractAndZeroize(SecretBytes secret) {
        try (secret) {
            return secret.expose(bytes -> new String(bytes, StandardCharsets.UTF_8));
        }
    }
}
