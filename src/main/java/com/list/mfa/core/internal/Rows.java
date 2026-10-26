package com.list.mfa.core.internal;

import java.time.Instant;

/** DB row types, kept in one place. Immutable; fields are read directly. Internal to the library. */
public final class Rows {

    private Rows() {
    }

    /** MFA_USER_APP_CONFIG (enabled row) joined with MFA_USER. externalUserId = MFA_USER.USER_CODE. */
    public static final class UserAppConfig {
        public final long uacId;
        public final long userId;
        public final String appCode;
        public final String externalUserId;
        public final String purpose;
        public final String authType;
        public final String mobileNo;
        public final String deviceId;
        public final String userStatus;

        public UserAppConfig(long uacId, long userId, String appCode, String externalUserId, String purpose,
                             String authType, String mobileNo, String deviceId, String userStatus) {
            this.uacId = uacId;
            this.userId = userId;
            this.appCode = appCode;
            this.externalUserId = externalUserId;
            this.purpose = purpose;
            this.authType = authType;
            this.mobileNo = mobileNo;
            this.deviceId = deviceId;
            this.userStatus = userStatus;
        }
    }

    public static final class AuthConfig {
        public final String authType;
        public final int otpLength;
        public final int expirySeconds;
        public final int maxAttempts;
        public final String msgTemplate;
        public final boolean enabled;

        public AuthConfig(String authType, int otpLength, int expirySeconds, int maxAttempts,
                          String msgTemplate, boolean enabled) {
            this.authType = authType;
            this.otpLength = otpLength;
            this.expirySeconds = expirySeconds;
            this.maxAttempts = maxAttempts;
            this.msgTemplate = msgTemplate;
            this.enabled = enabled;
        }
    }

    public static final class Challenge {
        public final String challengeId;
        public final long uacId;
        public final String appCode;
        public final String externalUserId;
        public final String purpose;
        public final String authType;
        public final String otpHash;
        public final String status;
        public final int attempts;
        public final int maxAttempts;
        public final Instant createdOn;
        public final Instant expiresOn;
        public final Instant verifiedOn;

        public Challenge(String challengeId, long uacId, String appCode, String externalUserId, String purpose,
                         String authType, String otpHash, String status, int attempts, int maxAttempts,
                         Instant createdOn, Instant expiresOn, Instant verifiedOn) {
            this.challengeId = challengeId;
            this.uacId = uacId;
            this.appCode = appCode;
            this.externalUserId = externalUserId;
            this.purpose = purpose;
            this.authType = authType;
            this.otpHash = otpHash;
            this.status = status;
            this.attempts = attempts;
            this.maxAttempts = maxAttempts;
            this.createdOn = createdOn;
            this.expiresOn = expiresOn;
            this.verifiedOn = verifiedOn;
        }
    }

    /** One MFA_USER_APP_CONFIG row, for the admin page. */
    public static final class AppAuth {
        public final String appCode;
        public final String purpose;
        public final String authType;
        public final boolean enabled;

        public AppAuth(String appCode, String purpose, String authType, boolean enabled) {
            this.appCode = appCode;
            this.purpose = purpose;
            this.authType = authType;
            this.enabled = enabled;
        }
    }

    /** One MFA_USER row with all its app configs, for the admin page. */
    public static final class UserRow {
        public final long userId;
        public final String userCode;
        public final String mobileNo;
        public final String deviceId;
        public final String status;
        public final java.util.List<AppAuth> auths;

        public UserRow(long userId, String userCode, String mobileNo, String deviceId, String status,
                       java.util.List<AppAuth> auths) {
            this.userId = userId;
            this.userCode = userCode;
            this.mobileNo = mobileNo;
            this.deviceId = deviceId;
            this.status = status;
            this.auths = auths;
        }

        /** The config row for app + purpose, or null (not enrolled). */
        public AppAuth auth(String appCode, String purpose) {
            for (AppAuth a : auths) {
                if (a.appCode.equals(appCode) && a.purpose.equals(purpose)) {
                    return a;
                }
            }
            return null;
        }
    }

    /** One row of mfa.user.import-sql. */
    public static final class CbsUser {
        public final String userCode;
        public final String mobileNo;
        public final String deviceId;

        public CbsUser(String userCode, String mobileNo, String deviceId) {
            this.userCode = userCode;
            this.mobileNo = mobileNo;
            this.deviceId = deviceId;
        }
    }

    public static final class AuditEntry {
        public final String challengeId;
        public final String appCode;
        public final String externalUserId;
        public final String purpose;
        public final String authType;
        public final String event;
        public final String resultCode;
        public final String clientIp;
        public final String details;

        public AuditEntry(String challengeId, String appCode, String externalUserId, String purpose,
                          String authType, String event, String resultCode, String clientIp, String details) {
            this.challengeId = challengeId;
            this.appCode = appCode;
            this.externalUserId = externalUserId;
            this.purpose = purpose;
            this.authType = authType;
            this.event = event;
            this.resultCode = resultCode;
            this.clientIp = clientIp;
            this.details = details;
        }

        @Override
        public String toString() {
            return "AuditEntry{" + event + " " + resultCode + ", challenge=" + challengeId + ", app=" + appCode
                    + ", user=" + externalUserId + ", purpose=" + purpose + ", authType=" + authType
                    + ", ip=" + clientIp + "}";
        }
    }
}
