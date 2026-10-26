package com.list.mfa.core;

/**
 * Every outcome the library can return. {@link #success} tells the host whether to let the user through
 * (or, for OTP_SENT / QR_GENERATED, whether to show the OTP page).
 */
public enum ResultCode {

    // ----- success -----
    OTP_SENT(true, "OTP sent to registered mobile number"),
    QR_GENERATED(true, "QR code generated"),
    NOT_REQUIRED(true, "Second factor not required for this user"),
    VERIFIED(true, "Second factor verified"),

    // ----- business failures (initiate) -----
    USER_NOT_ENROLLED(false, "User is not enrolled for MFA for this app and purpose"),
    USER_INACTIVE(false, "MFA user is inactive"),
    AUTH_TYPE_DISABLED(false, "Auth type is disabled at service level"),
    AUTH_TYPE_NOT_SUPPORTED(false, "Auth type is not supported yet"),
    MOBILE_NOT_REGISTERED(false, "No mobile number registered for user"),
    DEVICE_NOT_REGISTERED(false, "No QR device registered for user"),
    SMS_SEND_FAILED(false, "Could not queue SMS"),
    QR_GENERATION_FAILED(false, "Could not generate QR code"),

    // ----- business failures (verify) -----
    CHALLENGE_NOT_FOUND(false, "Challenge not found"),
    INVALID_OTP(false, "Invalid OTP"),
    EXPIRED(false, "Challenge expired"),
    LOCKED(false, "Too many wrong attempts, challenge locked"),
    ALREADY_USED(false, "Challenge already used"),

    // ----- request level -----
    BAD_REQUEST(false, "Invalid request"),
    INTERNAL_ERROR(false, "Internal error");

    public final boolean success;
    public final String defaultMessage;

    ResultCode(boolean success, String defaultMessage) {
        this.success = success;
        this.defaultMessage = defaultMessage;
    }

    public boolean isSuccess() {
        return success;
    }

    public String getDefaultMessage() {
        return defaultMessage;
    }
}
