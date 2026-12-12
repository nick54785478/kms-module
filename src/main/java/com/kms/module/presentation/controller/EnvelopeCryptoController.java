package com.kms.module.presentation.controller;

import com.kms.module.application.port.in.envelope.OpenDataUseCase;
import com.kms.module.application.port.in.envelope.OpenStreamUseCase;
import com.kms.module.application.port.in.envelope.SealDataUseCase;
import com.kms.module.application.port.in.envelope.SealStreamUseCase;
import com.kms.module.application.shared.command.envelope.OpenDataCommand;
import com.kms.module.application.shared.command.envelope.OpenStreamCommand;
import com.kms.module.application.shared.command.envelope.SealDataCommand;
import com.kms.module.application.shared.command.envelope.SealStreamCommand;
import com.kms.module.application.shared.dto.envelope.DataOpenedResult;
import com.kms.module.application.shared.dto.envelope.DataSealedResult;
import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import com.kms.module.presentation.assembler.EnvelopeCryptoResourceAssembler;
import com.kms.module.presentation.resource.in.envelope.OpenDataResource;
import com.kms.module.presentation.resource.in.envelope.SealDataResource;
import com.kms.module.presentation.resource.out.envelope.DataOpenedResource;
import com.kms.module.presentation.resource.out.envelope.DataSealedResource;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * 信封加密與大檔案串流加密 REST 表現層控制器（Inbound Adapter）。
 *
 * <p>提供模組 04（Envelope &amp; Stream Encryption）之單筆信封加解密與檔案串流加解密 API，
 * 僅依賴應用層 Inbound UseCase 介面與 {@link EnvelopeCryptoResourceAssembler}。
 */
@RestController
@RequestMapping("/api/v1/kms/envelope")
@Tag(name = "04. Envelope & Stream Encryption", description = "高併發信封加密（DEK 三維安全快取 + 本地 AES-GCM）與大檔案串流分塊加解密 API")
public class EnvelopeCryptoController {

    private final SealDataUseCase sealDataUseCase;
    private final OpenDataUseCase openDataUseCase;
    private final SealStreamUseCase sealStreamUseCase;
    private final OpenStreamUseCase openStreamUseCase;
    private final EnvelopeCryptoResourceAssembler assembler;

    /**
     * 建立信封與串流加密 REST 控制器。
     *
     * @param sealDataUseCase   單筆信封加密 UseCase
     * @param openDataUseCase   單筆信封解密 UseCase
     * @param sealStreamUseCase 大檔案串流加密 UseCase
     * @param openStreamUseCase 大檔案串流解密 UseCase
     * @param assembler         表現層資源防腐轉換器
     */
    public EnvelopeCryptoController(
            SealDataUseCase sealDataUseCase,
            OpenDataUseCase openDataUseCase,
            SealStreamUseCase sealStreamUseCase,
            OpenStreamUseCase openStreamUseCase,
            EnvelopeCryptoResourceAssembler assembler
    ) {
        this.sealDataUseCase = Objects.requireNonNull(sealDataUseCase, "sealDataUseCase must not be null");
        this.openDataUseCase = Objects.requireNonNull(openDataUseCase, "openDataUseCase must not be null");
        this.sealStreamUseCase = Objects.requireNonNull(sealStreamUseCase, "sealStreamUseCase must not be null");
        this.openStreamUseCase = Objects.requireNonNull(openStreamUseCase, "openStreamUseCase must not be null");
        this.assembler = Objects.requireNonNull(assembler, "assembler must not be null");
    }

    /**
     * 執行單筆信封加密（命中本地 Caffeine DEK 三維安全快取時免遠端呼叫 OpenBao）。
     *
     * @param resource 單筆信封加密請求載體
     * @return {@code 200 OK} 與 {@link DataSealedResource}
     */
    @PostMapping("/seal")
    @Operation(summary = "單筆信封加密 (Seal)", description = "透過 DataKey + Caffeine 三維安全快取 + 本地 AES-256-GCM 執行高速加密，支援 0-byte 至多 MB 負載")
    public ResponseEntity<DataSealedResource> seal(@RequestBody SealDataResource resource) {
        SealDataCommand command = assembler.toSealCommand(resource);
        try {
            DataSealedResult result = sealDataUseCase.seal(command);
            return ResponseEntity.ok(assembler.toSealedResource(result));
        } finally {
            command.plaintext().zeroize();
        }
    }

    /**
     * 執行單筆信封解密並驗證 BoundAAD 與完整性標籤。
     *
     * @param resource 單筆信封解密請求載體
     * @return {@code 200 OK} 與 {@link DataOpenedResource}
     */
    @PostMapping("/open")
    @Operation(summary = "單筆信封解密 (Open)", description = "解析 kms:v1:... 信封標頭、解開 DEK 並於本地驗證 BoundAAD 後還原明文")
    public ResponseEntity<DataOpenedResource> open(@RequestBody OpenDataResource resource) {
        OpenDataCommand command = assembler.toOpenCommand(resource);
        DataOpenedResult result = openDataUseCase.open(command);
        return ResponseEntity.ok(assembler.toOpenedResource(result));
    }

    /**
     * 上傳檔案並以 Google Tink {@code StreamingAead} 執行分塊串流加密下載。
     *
     * @param file           欲加密之檔案
     * @param keyRef         外層 KEK 邏輯金鑰路徑
     * @param chunkSizeBytes 選填之分塊大小（預設 65,536 bytes）
     * @param aadKey         選填之 AAD 鍵名
     * @param aadValue       選填之 AAD 值
     * @return {@code 200 OK} 與加密後之二進位檔案串流
     * @throws IOException 當檔案串流讀寫失敗時拋出
     */
    @PostMapping(value = "/stream/seal", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "檔案串流分塊加密 (Stream Seal)", description = "申請專屬一次性 DEK 並以 Google Tink AesGcmHkdfStreaming 分塊加密檔案")
    public ResponseEntity<byte[]> sealStream(
            @RequestPart("file") MultipartFile file,
            @Parameter(description = "外層 KEK 金鑰路徑，例如 keys/orders-payment-kek", required = true)
            @RequestParam("keyRef") String keyRef,
            @Parameter(description = "選填分塊大小（預設 65536）")
            @RequestParam(value = "chunkSizeBytes", required = false) Integer chunkSizeBytes,
            @Parameter(description = "選填 AAD 鍵名，例如 tenant")
            @RequestParam(value = "aadKey", required = false) String aadKey,
            @Parameter(description = "選填 AAD 值，例如 t01")
            @RequestParam(value = "aadValue", required = false) String aadValue
    ) throws IOException {
        if (file == null) {
            throw new InvalidKmsArgumentException("file part must not be null");
        }
        SealStreamCommand command = assembler.toSealStreamCommand(keyRef, chunkSizeBytes, aadKey, aadValue);
        ByteArrayOutputStream encryptedOut = new ByteArrayOutputStream();
        try (InputStream rawIn = file.getInputStream();
             OutputStream cipherOut = sealStreamUseCase.wrapEncryptingStream(command, encryptedOut)) {
            rawIn.transferTo(cipherOut);
        }
        String fileName = resolveSealedFileName(file.getOriginalFilename());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, buildAttachmentHeader(fileName))
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(encryptedOut.toByteArray());
    }

    /**
     * 上傳加密檔案並以 Google Tink {@code StreamingAead} 邊讀邊驗章解密下載。
     *
     * <p>為避免密文標頭外洩敏感檔名，{@code KMSS} 檔案格式本身不儲存原始檔名；
     * 若上傳檔名以 {@code .kms} 結尾（例如 {@code report.txt.kms}），本端點會於安全清洗後自動去除
     * {@code .kms} 還原下載檔名（{@code report.txt}），否則預設為 {@code decrypted.bin}。
     *
     * @param file     已加密之 {@code .kms} 檔案
     * @param aadKey   選填之 AAD 鍵名（須與加密時一致）
     * @param aadValue 選填之 AAD 值（須與加密時一致）
     * @return {@code 200 OK} 與驗章還原之原始二進位檔案
     * @throws IOException 當檔案串流讀寫失敗時拋出
     */
    @PostMapping(value = "/stream/open", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "檔案串流分塊解密 (Stream Open)", description = "讀取自描述串流標頭並驗章還原檔案（自動去除 .kms 副檔名或退回 decrypted.bin）；任何截斷、竄改或 AAD 錯誤皆回傳 400 INTEGRITY_CHECK_FAILED")
    public ResponseEntity<byte[]> openStream(
            @RequestPart("file") MultipartFile file,
            @Parameter(description = "選填 AAD 鍵名（須與加密時一致）")
            @RequestParam(value = "aadKey", required = false) String aadKey,
            @Parameter(description = "選填 AAD 值（須與加密時一致）")
            @RequestParam(value = "aadValue", required = false) String aadValue
    ) throws IOException {
        if (file == null) {
            throw new InvalidKmsArgumentException("file part must not be null");
        }
        OpenStreamCommand command = assembler.toOpenStreamCommand(aadKey, aadValue);
        ByteArrayOutputStream plainOut = new ByteArrayOutputStream();
        try (InputStream rawIn = file.getInputStream();
             InputStream plainIn = openStreamUseCase.wrapDecryptingStream(command, rawIn)) {
            plainIn.transferTo(plainOut);
        }
        String fileName = resolveOpenedFileName(file.getOriginalFilename());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, buildAttachmentHeader(fileName))
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(plainOut.toByteArray());
    }

    private String resolveSealedFileName(String originalFileName) {
        String sanitized = sanitizeFileName(originalFileName);
        if (sanitized == null) {
            return "encrypted.kms";
        }
        return sanitized + ".kms";
    }

    private String resolveOpenedFileName(String originalFileName) {
        String sanitized = sanitizeFileName(originalFileName);
        if (sanitized == null) {
            return "decrypted.bin";
        }
        if (sanitized.toLowerCase(Locale.ROOT).endsWith(".kms") && sanitized.length() > 4) {
            String restored = sanitizeFileName(sanitized.substring(0, sanitized.length() - 4));
            if (restored != null) {
                return restored;
            }
        }
        return "decrypted.bin";
    }

    private String sanitizeFileName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        int lastSlash = Math.max(rawName.lastIndexOf('/'), rawName.lastIndexOf('\\'));
        String baseName = (lastSlash >= 0 ? rawName.substring(lastSlash + 1) : rawName).trim();
        String cleaned = baseName.replaceAll("[\\r\\n\\t\"\\\\/:*?<>|]", "").trim();
        if (cleaned.isEmpty() || ".".equals(cleaned) || "..".equals(cleaned)) {
            return null;
        }
        return cleaned;
    }

    private String buildAttachmentHeader(String fileName) {
        return ContentDisposition.attachment()
                .filename(fileName, StandardCharsets.UTF_8)
                .build()
                .toString();
    }
}
