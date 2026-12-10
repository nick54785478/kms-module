package com.kms.module.application.shared.security;

import com.kms.module.application.shared.exception.InvalidKmsArgumentException;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 金鑰資源識別符安全基元（Technical Value Object）。
 *
 * <p>支援兩種標準格式並於建構期嚴格驗證字元白名單（杜絕路徑穿越與注入攻擊）：
 * <ul>
 *   <li>Google KMS 相容完整路徑：{@code projects/{p}/locations/{l}/keyRings/{kr}/cryptoKeys/{k}[/cryptoKeyVersions/{v}]}</li>
 *   <li>輕量 SDK 簡化路徑：{@code keys/{k}[/versions/{v}]}</li>
 * </ul>
 */
public final class KeyRef {

    private static final String SEGMENT = "[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}";

    private static final Pattern FULL_PATTERN = Pattern.compile(
            "^projects/(" + SEGMENT + ")/locations/(" + SEGMENT + ")/keyRings/(" + SEGMENT
                    + ")/cryptoKeys/(" + SEGMENT + ")(?:/cryptoKeyVersions/([1-9][0-9]*))?$"
    );

    private static final Pattern SHORT_PATTERN = Pattern.compile(
            "^keys/(" + SEGMENT + ")(?:/versions/([1-9][0-9]*))?$"
    );

    private final String canonicalKeyPath;
    private final Integer version;
    private final boolean fullFormat;

    private KeyRef(String canonicalKeyPath, Integer version, boolean fullFormat) {
        this.canonicalKeyPath = canonicalKeyPath;
        this.version = version;
        this.fullFormat = fullFormat;
    }

    /**
     * 解析並驗證金鑰識別路徑字串。
     *
     * @param raw 原始金鑰路徑字串
     * @return 驗證通過之 {@link KeyRef} 實例
     * @throws InvalidKmsArgumentException 當格式不符、含非法字元或版本號小於 1 時拋出
     */
    public static KeyRef parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new InvalidKmsArgumentException("keyRef must not be null or blank");
        }
        String trimmed = raw.trim();

        Matcher fullMatcher = FULL_PATTERN.matcher(trimmed);
        if (fullMatcher.matches()) {
            String keyPath = "projects/" + fullMatcher.group(1)
                    + "/locations/" + fullMatcher.group(2)
                    + "/keyRings/" + fullMatcher.group(3)
                    + "/cryptoKeys/" + fullMatcher.group(4);
            Integer parsedVersion = parseVersion(fullMatcher.group(5));
            return new KeyRef(keyPath, parsedVersion, true);
        }

        Matcher shortMatcher = SHORT_PATTERN.matcher(trimmed);
        if (shortMatcher.matches()) {
            String keyPath = "keys/" + shortMatcher.group(1);
            Integer parsedVersion = parseVersion(shortMatcher.group(2));
            return new KeyRef(keyPath, parsedVersion, false);
        }

        throw new InvalidKmsArgumentException(
                "Invalid keyRef format; expected 'keys/{name}[/versions/{v}]' or "
                        + "'projects/{p}/locations/{l}/keyRings/{kr}/cryptoKeys/{k}[/cryptoKeyVersions/{v}]'"
        );
    }

    /**
     * 取得不含版本號之正規化邏輯金鑰路徑。
     *
     * @return 邏輯金鑰路徑
     */
    public String canonicalKeyPath() {
        return canonicalKeyPath;
    }

    /**
     * 檢查此識別符是否帶有明確版本號。
     *
     * @return 若有版本號回傳 {@code true}
     */
    public boolean hasVersion() {
        return version != null;
    }

    /**
     * 取得版本號（若未指定版本則回傳 {@code null}）。
     *
     * @return 版本號或 {@code null}
     */
    public Integer version() {
        return version;
    }

    /**
     * 產生綁定特定版本號之新 {@link KeyRef} 實例。
     *
     * @param targetVersion 目標版本號（必須大於等於 1）
     * @return 含指定版本號之新 {@link KeyRef}
     */
    public KeyRef withVersion(int targetVersion) {
        if (targetVersion < 1) {
            throw new InvalidKmsArgumentException("version must be >= 1");
        }
        return new KeyRef(canonicalKeyPath, targetVersion, fullFormat);
    }

    /**
     * 產生移除版本號之邏輯金鑰 {@link KeyRef}。
     *
     * @return 不含版本號之 {@link KeyRef}
     */
    public KeyRef withoutVersion() {
        return new KeyRef(canonicalKeyPath, null, fullFormat);
    }

    /**
     * 回傳完整標準路徑字串（若有版本號則附帶版本段）。
     *
     * @return 完整路徑字串
     */
    public String fullPath() {
        if (version == null) {
            return canonicalKeyPath;
        }
        return fullFormat
                ? canonicalKeyPath + "/cryptoKeyVersions/" + version
                : canonicalKeyPath + "/versions/" + version;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof KeyRef that)) {
            return false;
        }
        return Objects.equals(canonicalKeyPath, that.canonicalKeyPath)
                && Objects.equals(version, that.version);
    }

    @Override
    public int hashCode() {
        return Objects.hash(canonicalKeyPath, version);
    }

    @Override
    public String toString() {
        return fullPath();
    }

    private static Integer parseVersion(String rawVersion) {
        if (rawVersion == null) {
            return null;
        }
        try {
            int v = Integer.parseInt(rawVersion);
            if (v < 1) {
                throw new InvalidKmsArgumentException("version must be >= 1");
            }
            return v;
        } catch (NumberFormatException ex) {
            throw new InvalidKmsArgumentException("version exceeds integer range");
        }
    }
}
