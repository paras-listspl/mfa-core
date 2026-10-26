package com.list.mfa.core;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Outcome of initiate / verify. The host only needs {@link #getCode()} (or {@link #isSuccess()}).
 * Immutable and safe to keep in the HTTP session.
 *
 * <p>Data keys: challengeId, authType, expiresAt, expirySeconds, maskedMobile (SMS_OTP), qrImage (LEGACY_QR,
 * a {@code data:image/png;base64,...} URI for {@code <img src>}), attemptsLeft (INVALID_OTP),
 * externalUserId / purpose (VERIFIED).
 */
public final class MfaResult implements java.io.Serializable {

    private static final long serialVersionUID = 1L;

    private final ResultCode code;
    private final String message;
    private final Map<String, Object> data;

    private MfaResult(ResultCode code, String message, Map<String, Object> data) {
        this.code = code;
        this.message = message;
        this.data = data == null ? Collections.emptyMap() : Collections.unmodifiableMap(new LinkedHashMap<>(data));
    }

    public static MfaResult of(ResultCode rc, String message, Map<String, Object> data) {
        return new MfaResult(rc, message != null ? message : rc.defaultMessage, data);
    }

    public static MfaResult of(ResultCode rc) {
        return of(rc, null, null);
    }

    public static MfaResult of(ResultCode rc, Map<String, Object> data) {
        return of(rc, null, data);
    }

    public boolean isSuccess() {
        return code.success;
    }

    /** "SUCCESS" or "FAILED", same as the mfa-service response. */
    public String getStatus() {
        return code.success ? "SUCCESS" : "FAILED";
    }

    public ResultCode getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }

    public Map<String, Object> getData() {
        return data;
    }

    public Object get(String key) {
        return data.get(key);
    }

    public String getChallengeId() {
        return (String) data.get("challengeId");
    }

    public String getAuthType() {
        return (String) data.get("authType");
    }

    public String getMaskedMobile() {
        return (String) data.get("maskedMobile");
    }

    public String getQrImage() {
        return (String) data.get("qrImage");
    }

    /** Only set for INVALID_OTP. */
    public Integer getAttemptsLeft() {
        return (Integer) data.get("attemptsLeft");
    }

    @Override
    public String toString() {
        // qrImage is a long base64 string; keep logs readable.
        Map<String, Object> shown = new LinkedHashMap<>(data);
        shown.computeIfPresent("qrImage", (k, v) -> "<" + v.toString().length() + " chars>");
        return "MfaResult{" + getStatus() + ", " + code + ", " + message + ", " + shown + "}";
    }
}
