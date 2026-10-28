package com.list.mfa.core;

import com.list.mfa.core.internal.MfaDao;
import com.list.mfa.core.internal.Jdbc;
import com.list.mfa.core.internal.OtpUtil;
import com.list.mfa.core.internal.Rows.AuditEntry;
import com.list.mfa.core.internal.Rows.AuthConfig;
import com.list.mfa.core.internal.Rows.Challenge;
import com.list.mfa.core.internal.Rows.UserAppConfig;
import com.list.mfa.core.internal.SmsSender;
import com.list.mfa.core.qr.LegacyQrPayloadEncryptor;
import com.list.mfa.core.qr.QrGenerator;
import com.list.mfa.core.qr.QrPayloadEncryptor;
import com.list.mfa.core.qr.RsaQrPayloadEncryptor;

import javax.sql.DataSource;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.sql.Connection;
import java.nio.file.Paths;
import java.sql.SQLException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static com.list.mfa.core.internal.Jdbc.closeQuietly;
import static com.list.mfa.core.internal.Jdbc.inTx;

/**
 * The core flow: initiate a challenge, verify it. Every outcome is audited.
 * Audit rows are written after the business transaction has ended, so they survive a rollback.
 *
 * <p>Thread-safe: create one per application (or use {@link Mfa#get()}) and share it.
 * initiate/verify never throw; every problem comes back as a FAILED {@link MfaResult}.
 */
public class MfaService {

    private static final Logger LOG = System.getLogger(MfaService.class.getName());

    /** Purposes, as stored in MFA_USER_APP_CONFIG.PURPOSE. */
    public static final String LOGIN = "LOGIN";
    public static final String AUTHORIZE = "AUTHORIZE";

    static final String NO_AUTH = "NO_AUTH";
    static final String SMS_OTP = "SMS_OTP";
    static final String LEGACY_QR = "LEGACY_QR";

    private static final Set<String> PURPOSES = Set.of(LOGIN, AUTHORIZE);
    private static final Pattern APP_CODE = Pattern.compile("^[A-Za-z0-9_\\-]{1,30}$");
    private static final Pattern UUID_RE = Pattern.compile("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");
    private static final Pattern OTP_RE = Pattern.compile("^[0-9]{4,10}$");

    private final ConnectionProvider db;
    private final MfaDao dao = new MfaDao();
    private final SmsSender sms;
    private final QrGenerator qr;
    private final String userMobileSql;
    private final String userDeviceSql;

    public MfaService(ConnectionProvider db, MfaSettings settings) {
        this(db, settings, qrEncryptorFor(settings));
    }

    public MfaService(DataSource dataSource, MfaSettings settings) {
        this(Objects.requireNonNull(dataSource, "dataSource")::getConnection, settings);
    }

    /** With a custom QR scheme (or a fake one in tests). */
    public MfaService(ConnectionProvider db, MfaSettings settings, QrPayloadEncryptor qrEncryptor) {
        this.db = Objects.requireNonNull(db, "connection provider");
        this.sms = new SmsSender(settings.getSmsOutwardNoSql(), settings.getSmsInsertSql(),
                settings.getSmsRetryMax());
        this.qr = new QrGenerator(qrEncryptor, settings.getQrPayloadFormat(), settings.getQrSizePx());
        this.userMobileSql = settings.getUserMobileSql();
        this.userDeviceSql = settings.getUserDeviceSql();
    }

    /** Built-in RSA when a key is configured (parsed now, so a bad key fails at startup), else QRValidationApp.jar. */
    private static QrPayloadEncryptor qrEncryptorFor(MfaSettings s) {
        if (s.getQrPrivateKey() != null) {
            return new RsaQrPayloadEncryptor(s.getQrPrivateKey());
        }
        if (s.getQrPrivateKeyFile() != null) {
            return RsaQrPayloadEncryptor.fromFile(Paths.get(s.getQrPrivateKeyFile()));
        }
        return new LegacyQrPayloadEncryptor(s.getQrEncryptorClass(), s.getQrEncryptorMethod(), s.getQrEncryptorJar());
    }

    // =================================================================== initiate

    /**
     * Starts a second factor for a user who has passed the first one.
     *
     * @param appCode        MFA_CONSUMER_APP.APP_CODE, e.g. "EFT"
     * @param externalUserId the user id as known by the calling app
     * @param purpose        {@link #LOGIN} or {@link #AUTHORIZE}
     * @param clientIp       for the audit row (may be null)
     * @return OTP_SENT / QR_GENERATED (show the OTP page; keep {@link MfaResult#getChallengeId()}),
     *         NOT_REQUIRED (let the user in), or a FAILED code (reject)
     */
    public MfaResult initiate(String appCode, String externalUserId, String purpose, String clientIp) {
        String app = trim(appCode);
        String extUser = trim(externalUserId);
        String purp = purpose == null ? null : purpose.trim().toUpperCase(Locale.ROOT);
        String authType = null;
        String challengeId = null;
        Connection c = null;
        MfaResult resp;
        try {
            validateInitiate(app, extUser, purp);
            c = open();

            // No row for (app, user code, purpose) - unknown app, unknown user or disabled - is "not enrolled".
            UserAppConfig cfg = dao.findEnabledConfig(c, app, extUser, purp);
            if (cfg == null) {
                throw new MfaException(ResultCode.USER_NOT_ENROLLED);
            }
            authType = cfg.authType;
            if (!"A".equals(cfg.userStatus)) {
                throw new MfaException(ResultCode.USER_INACTIVE);
            }

            AuthConfig ac = dao.findAuthConfig(c, authType);
            if (ac == null || !ac.enabled) {
                throw new MfaException(ResultCode.AUTH_TYPE_DISABLED);
            }

            switch (authType) {
                case NO_AUTH:
                    resp = MfaResult.of(ResultCode.NOT_REQUIRED, data("authType", authType));
                    break;
                case SMS_OTP:
                    challengeId = UUID.randomUUID().toString();
                    resp = startSms(c, cfg, ac, challengeId);
                    break;
                case LEGACY_QR:
                    challengeId = UUID.randomUUID().toString();
                    resp = startQr(c, cfg, ac, challengeId);
                    break;
                default:
                    throw new MfaException(ResultCode.AUTH_TYPE_NOT_SUPPORTED,
                            "Auth type " + authType + " not supported yet");
            }
        } catch (MfaException e) {
            resp = MfaResult.of(e.code, e.getMessage(), null);
        } catch (Exception e) {
            LOG.log(Level.ERROR, "initiate failed app=" + app + " user=" + extUser, e);
            resp = MfaResult.of(ResultCode.INTERNAL_ERROR);
        }
        auditAndClose(c, new AuditEntry(challengeId, app, extUser, purp, authType, "INITIATE", resp.getCode().name(),
                clientIp, resp.getCode() == ResultCode.INTERNAL_ERROR ? null : resp.getMessage()));
        return resp;
    }

    private MfaResult startSms(Connection c, UserAppConfig cfg, AuthConfig ac, String challengeId)
            throws SQLException {
        String mobileNo = contact(c, userMobileSql, cfg.mobileNo, cfg.externalUserId);
        if (isBlank(mobileNo)) {
            throw new MfaException(ResultCode.MOBILE_NOT_REGISTERED);
        }
        String otp = OtpUtil.generate(ac.otpLength);
        Challenge ch = newChallenge(challengeId, cfg, ac, otp);
        String text = (ac.msgTemplate == null ? "{otp} is your OTP. Valid for {expiryMin} min." : ac.msgTemplate)
                .replace("{otp}", otp)
                .replace("{expiryMin}", String.valueOf((ac.expirySeconds + 59) / 60))
                .replace("{appCode}", cfg.appCode)
                .replace("{purpose}", cfg.purpose.toLowerCase(Locale.ROOT));

        // Challenge row and SMS row commit together; any exception rolls both back.
        inTx(c, tx -> {
            dao.insertChallenge(tx, ch);
            try {
                sms.send(tx, mobileNo, text);
            } catch (SQLException e) {
                LOG.log(Level.ERROR, "SMS queue insert failed for challenge " + challengeId, e);
                throw new MfaException(ResultCode.SMS_SEND_FAILED);
            }
            return null;
        });

        Map<String, Object> d = challengeData(ch);
        d.put("maskedMobile", mask(mobileNo));
        return MfaResult.of(ResultCode.OTP_SENT, d);
    }

    private MfaResult startQr(Connection c, UserAppConfig cfg, AuthConfig ac, String challengeId)
            throws SQLException {
        String deviceId = contact(c, userDeviceSql, cfg.deviceId, cfg.externalUserId);
        if (isBlank(deviceId)) {
            throw new MfaException(ResultCode.DEVICE_NOT_REGISTERED);
        }
        String otp = OtpUtil.generate(ac.otpLength);
        String image;
        try {
            Map<String, String> values = new LinkedHashMap<>();
            values.put("otp", otp);
            values.put("deviceId", deviceId);
            values.put("externalUserId", cfg.externalUserId);
            values.put("appCode", cfg.appCode);
            values.put("purpose", cfg.purpose);
            values.put("challengeId", challengeId);
            image = qr.generateDataUri(values);
        } catch (RuntimeException e) {
            LOG.log(Level.ERROR, "QR generation failed for challenge " + challengeId, e);
            throw new MfaException(ResultCode.QR_GENERATION_FAILED);
        }
        Challenge ch = newChallenge(challengeId, cfg, ac, otp);
        dao.insertChallenge(c, ch);

        Map<String, Object> d = challengeData(ch);
        d.put("qrImage", image);
        return MfaResult.of(ResultCode.QR_GENERATED, d);
    }

    /**
     * Mobile no / device id: the live CBS value (mfa.user.mobile-sql / device-sql) when configured and present,
     * otherwise the value stored on MFA_USER (from the import, or entered on the admin page). A failing lookup
     * (bad SQL, missing grant, CBS down) is logged and also falls back to MFA_USER.
     */
    private String contact(Connection c, String lookupSql, String stored, String userCode) {
        String live = null;
        if (lookupSql != null) {
            try {
                live = dao.lookupContact(c, lookupSql, userCode);
            } catch (SQLException e) {
                LOG.log(Level.WARNING, "Contact lookup failed for user " + userCode + ", using MFA_USER value", e);
            }
        }
        return live != null ? live : stored;
    }

    // =================================================================== verify

    private static final class VerifyOutcome {
        final MfaResult resp;
        final Challenge challenge;
        final String appCode;

        VerifyOutcome(MfaResult resp, Challenge challenge, String appCode) {
            this.resp = resp;
            this.challenge = challenge;
            this.appCode = appCode;
        }
    }

    /**
     * Checks the OTP the user typed.
     *
     * @return VERIFIED (complete the login), INVALID_OTP (let them retry; see attemptsLeft),
     *         or LOCKED / EXPIRED / ALREADY_USED / CHALLENGE_NOT_FOUND (start again)
     */
    public MfaResult verify(String challengeId, String otp, String clientIp) {
        final String id = trim(challengeId);
        final String code = trim(otp);
        VerifyOutcome out = null;
        Connection c = null;
        MfaResult resp;
        try {
            if (isBlank(id) || !UUID_RE.matcher(id).matches()) {
                throw new MfaException(ResultCode.BAD_REQUEST, "challengeId is required and must be a UUID");
            }
            if (isBlank(code) || !OTP_RE.matcher(code).matches()) {
                throw new MfaException(ResultCode.BAD_REQUEST, "otp is required and must be 4-10 digits");
            }
            c = open();
            // Lock row -> decide -> persist new state, all in one transaction.
            out = inTx(c, tx -> {
                Challenge ch = dao.lockChallenge(tx, id);
                if (ch == null) {
                    throw new MfaException(ResultCode.CHALLENGE_NOT_FOUND);
                }
                return new VerifyOutcome(evaluate(tx, ch, code), ch, ch.appCode);
            });
            resp = out.resp;
        } catch (MfaException e) {
            resp = MfaResult.of(e.code, e.getMessage(), null);
        } catch (Exception e) {
            LOG.log(Level.ERROR, "verify failed challenge=" + id, e);
            resp = MfaResult.of(ResultCode.INTERNAL_ERROR);
        }
        Challenge ch = out == null ? null : out.challenge;
        auditAndClose(c, new AuditEntry(validUuidOrNull(id), out == null ? null : out.appCode,
                ch == null ? null : ch.externalUserId, ch == null ? null : ch.purpose,
                ch == null ? null : ch.authType, "VERIFY", resp.getCode().name(), clientIp, null));
        return resp;
    }

    /** Decides the outcome for a locked challenge and persists the new state. */
    private MfaResult evaluate(Connection tx, Challenge ch, String otp) throws SQLException {
        Map<String, Object> d = data("challengeId", ch.challengeId);
        switch (ch.status) {
            case "VERIFIED":
                return MfaResult.of(ResultCode.ALREADY_USED, d);
            case "LOCKED":
                return MfaResult.of(ResultCode.LOCKED, d);
            case "EXPIRED":
                return MfaResult.of(ResultCode.EXPIRED, d);
            default:
                break;
        }
        Instant now = Instant.now();
        if (now.isAfter(ch.expiresOn)) {
            dao.updateChallenge(tx, ch.challengeId, "EXPIRED", ch.attempts, null);
            return MfaResult.of(ResultCode.EXPIRED, d);
        }
        if (OtpUtil.matches(ch.challengeId, otp, ch.otpHash)) {
            dao.updateChallenge(tx, ch.challengeId, "VERIFIED", ch.attempts + 1, now);
            d.put("externalUserId", ch.externalUserId);
            d.put("purpose", ch.purpose);
            d.put("authType", ch.authType);
            return MfaResult.of(ResultCode.VERIFIED, d);
        }
        int attempts = ch.attempts + 1;
        if (attempts >= ch.maxAttempts) {
            dao.updateChallenge(tx, ch.challengeId, "LOCKED", attempts, null);
            return MfaResult.of(ResultCode.LOCKED, d);
        }
        dao.updateChallenge(tx, ch.challengeId, "PENDING", attempts, null);
        d.put("attemptsLeft", ch.maxAttempts - attempts);
        return MfaResult.of(ResultCode.INVALID_OTP, d);
    }

    // =================================================================== health

    /** True when the MFA schema answers {@code SELECT 1 FROM DUAL}. */
    public boolean ping() {
        Connection c = null;
        try {
            c = db.getConnection();
            return dao.ping(c);
        } catch (SQLException | RuntimeException e) {
            LOG.log(Level.WARNING, "DB ping failed: " + e.getMessage());
            return false;
        } finally {
            closeQuietly(c);
        }
    }

    // =================================================================== connection / transaction

    private Connection open() throws SQLException {
        return Jdbc.open(db);
    }

    /** Audit on the (now auto-commit) business connection, or a fresh one if there was none; then close. */
    private void auditAndClose(Connection c, AuditEntry a) {
        Connection ac = c;
        try {
            if (ac == null) {
                ac = open();
            }
            dao.audit(ac, a);
        } catch (SQLException | RuntimeException e) {
            LOG.log(Level.ERROR, "Audit skipped, no DB connection: " + a, e);
        } finally {
            closeQuietly(ac);
        }
    }

    // =================================================================== helpers

    private static void validateInitiate(String appCode, String extUser, String purpose) {
        if (isBlank(appCode) || !APP_CODE.matcher(appCode).matches()) {
            throw new MfaException(ResultCode.BAD_REQUEST, "appCode is required (max 30, letters/digits/_/-)");
        }
        if (isBlank(extUser) || extUser.length() > 50) {
            throw new MfaException(ResultCode.BAD_REQUEST, "externalUserId is required (max 50)");
        }
        if (purpose == null || !PURPOSES.contains(purpose)) {
            throw new MfaException(ResultCode.BAD_REQUEST, "purpose must be one of " + PURPOSES);
        }
    }

    private static Challenge newChallenge(String id, UserAppConfig cfg, AuthConfig ac, String otp) {
        Instant now = Instant.now();
        return new Challenge(id, cfg.uacId, cfg.appCode, cfg.externalUserId, cfg.purpose, cfg.authType,
                OtpUtil.hash(id, otp), "PENDING", 0, Math.max(1, ac.maxAttempts), now,
                now.plusSeconds(ac.expirySeconds), null);
    }

    private static Map<String, Object> challengeData(Challenge ch) {
        Map<String, Object> d = data("challengeId", ch.challengeId);
        d.put("authType", ch.authType);
        d.put("expiresAt", ch.expiresOn.toString());
        d.put("expirySeconds", ch.expiresOn.getEpochSecond() - ch.createdOn.getEpochSecond());
        return d;
    }

    private static Map<String, Object> data(String k, Object v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(k, v);
        return m;
    }

    static String mask(String mobile) {
        if (mobile == null || mobile.length() <= 4) {
            return "XXXX";
        }
        return "X".repeat(mobile.length() - 4) + mobile.substring(mobile.length() - 4);
    }

    private static String validUuidOrNull(String s) {
        return s != null && UUID_RE.matcher(s).matches() ? s : null;
    }

    private static String trim(String s) {
        return s == null ? null : s.trim();
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
