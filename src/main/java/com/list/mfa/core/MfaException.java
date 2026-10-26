package com.list.mfa.core;

/**
 * Carries a ResultCode out of the core flow; turned into a FAILED {@link MfaResult} + audit row by MfaService.
 * Never thrown to the host from initiate/verify.
 */
public class MfaException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public final ResultCode code;

    public MfaException(ResultCode code) {
        this(code, code.defaultMessage, null);
    }

    public MfaException(ResultCode code, String message) {
        this(code, message, null);
    }

    public MfaException(ResultCode code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }
}
