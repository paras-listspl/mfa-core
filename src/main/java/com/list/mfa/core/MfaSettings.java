package com.list.mfa.core;

import com.list.mfa.core.internal.OracleUrls;

import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * All mfa.* settings. Same keys and defaults as mfa-service's application.properties, plus mfa.db.*.
 * Building fails fast if anything required is missing.
 *
 * <pre>
 *     MfaSettings s = MfaSettings.fromProperties(props);
 *     MfaSettings s = MfaSettings.builder().smsOutwardNoSql("...").smsInsertSql("...").qrPayloadFormat("...").build();
 * </pre>
 *
 * Values may use {@code ${NAME}} or {@code ${NAME:default}}, resolved from system properties, then environment
 * variables (e.g. {@code mfa.db.password=${MFA_DB_PASSWORD}}).
 */
public final class MfaSettings {

    private static final System.Logger LOG = System.getLogger(MfaSettings.class.getName());

    // ---------- DB (all optional: the host may pass its own ConnectionProvider instead) ----------
    private final String dbJndi;
    private final String dbUrl;
    private final String dbUser;
    private final String dbPassword;
    private final String dbDriver;

    // ---------- SMS_OTP ----------
    private final String smsOutwardNoSql;
    private final String smsInsertSql;
    private final int smsRetryMax;

    // ---------- contact lookup (optional: default is MFA_USER.MOBILE_NO / DEVICE_ID) ----------
    private final String userMobileSql;
    private final String userDeviceSql;
    private final String userImportSql;

    // ---------- admin page ----------
    private final String adminPassword;
    private final java.util.List<String> adminApps;

    // ---------- LEGACY_QR ----------
    private final String qrEncryptorClass;
    private final String qrEncryptorMethod;
    private final String qrEncryptorJar;
    private final String qrPrivateKey;
    private final String qrPrivateKeyFile;
    private final String qrPayloadFormat;
    private final int qrSizePx;

    private MfaSettings(Builder b) {
        this.dbJndi = blankToNull(b.dbJndi);
        this.dbUrl = dbUrl(blankToNull(b.dbUrl));
        this.dbUser = blankToNull(b.dbUser);
        this.dbPassword = b.dbPassword;
        this.dbDriver = blankToNull(b.dbDriver);
        this.smsOutwardNoSql = require(b.smsOutwardNoSql, "mfa.sms.outward-no-sql");
        this.smsInsertSql = require(b.smsInsertSql, "mfa.sms.insert-sql");
        this.smsRetryMax = b.smsRetryMax;
        this.userMobileSql = lookupSql(b.userMobileSql, "mfa.user.mobile-sql");
        this.userDeviceSql = lookupSql(b.userDeviceSql, "mfa.user.device-sql");
        this.userImportSql = blankToNull(b.userImportSql);
        if (userImportSql != null && userImportSql.indexOf('?') >= 0) {
            throw new IllegalStateException("mfa.user.import-sql takes no ? parameters");
        }
        this.adminPassword = blankToNull(b.adminPassword);
        if (adminPassword != null && adminPassword.startsWith(SHA256_PREFIX)
                && !adminPassword.substring(SHA256_PREFIX.length()).matches("[0-9a-fA-F]{64}")) {
            throw new IllegalStateException("mfa.admin.password sha256: must be followed by 64 hex characters");
        }
        if (adminPassword != null && !adminPassword.startsWith(SHA256_PREFIX)
                && adminPassword.length() < MIN_ADMIN_PASSWORD) {
            throw new IllegalStateException("mfa.admin.password must be at least " + MIN_ADMIN_PASSWORD
                    + " characters (or sha256:<hex>)");
        }
        java.util.List<String> apps = new java.util.ArrayList<>();
        for (String a : (b.adminApps == null ? "" : b.adminApps).split(",")) {
            if (!a.isBlank() && !apps.contains(a.trim().toUpperCase())) {
                apps.add(a.trim().toUpperCase());
            }
        }
        this.adminApps = java.util.Collections.unmodifiableList(apps);
        this.qrEncryptorClass = require(b.qrEncryptorClass, "mfa.qr.encryptor-class");
        this.qrEncryptorMethod = require(b.qrEncryptorMethod, "mfa.qr.encryptor-method");
        this.qrEncryptorJar = blankToNull(b.qrEncryptorJar);
        this.qrPrivateKey = blankToNull(b.qrPrivateKey);
        this.qrPrivateKeyFile = blankToNull(b.qrPrivateKeyFile);
        if (qrPrivateKey != null && qrPrivateKeyFile != null) {
            throw new IllegalStateException("Set only one of mfa.qr.private-key and mfa.qr.private-key-file");
        }
        this.qrPayloadFormat = require(b.qrPayloadFormat, "mfa.qr.payload-format");
        this.qrSizePx = b.qrSizePx;
        if (qrSizePx < 50 || qrSizePx > 2000) {
            throw new IllegalStateException("mfa.qr.size-px must be 50..2000");
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Reads the mfa.* keys; unknown keys are ignored. */
    public static MfaSettings fromProperties(Properties p) {
        Builder b = builder();
        b.dbJndi(get(p, "mfa.db.jndi"));
        b.dbUrl(get(p, "mfa.db.url"));
        b.dbUser(get(p, "mfa.db.user"));
        b.dbPassword(get(p, "mfa.db.password"));
        b.dbDriver(get(p, "mfa.db.driver"));
        b.smsOutwardNoSql(get(p, "mfa.sms.outward-no-sql"));
        b.smsInsertSql(get(p, "mfa.sms.insert-sql"));
        b.userMobileSql(get(p, "mfa.user.mobile-sql"));
        b.userDeviceSql(get(p, "mfa.user.device-sql"));
        b.userImportSql(get(p, "mfa.user.import-sql"));
        b.adminPassword(get(p, "mfa.admin.password"));
        b.adminApps(get(p, "mfa.admin.apps"));
        String v;
        if ((v = get(p, "mfa.sms.retry-max")) != null) {
            b.smsRetryMax(toInt(v, "mfa.sms.retry-max"));
        }
        if ((v = get(p, "mfa.qr.encryptor-class")) != null) {
            b.qrEncryptorClass(v);
        }
        if ((v = get(p, "mfa.qr.encryptor-method")) != null) {
            b.qrEncryptorMethod(v);
        }
        b.qrEncryptorJar(get(p, "mfa.qr.encryptor-jar"));
        b.qrPrivateKey(get(p, "mfa.qr.private-key"));
        b.qrPrivateKeyFile(get(p, "mfa.qr.private-key-file"));
        b.qrPayloadFormat(get(p, "mfa.qr.payload-format"));
        if ((v = get(p, "mfa.qr.size-px")) != null) {
            b.qrSizePx(toInt(v, "mfa.qr.size-px"));
        }
        return b.build();
    }

    // ------------------------------------------------------------------ getters

    public String getDbJndi() {
        return dbJndi;
    }

    public String getDbUrl() {
        return dbUrl;
    }

    public String getDbUser() {
        return dbUser;
    }

    public String getDbPassword() {
        return dbPassword;
    }

    public String getDbDriver() {
        return dbDriver;
    }

    public String getSmsOutwardNoSql() {
        return smsOutwardNoSql;
    }

    public String getSmsInsertSql() {
        return smsInsertSql;
    }

    public int getSmsRetryMax() {
        return smsRetryMax;
    }

    /** SQL for the user's mobile number (one ? = external user id), or null to use MFA_USER.MOBILE_NO. */
    public String getUserMobileSql() {
        return userMobileSql;
    }

    /** SQL for the user's QR device id (one ? = external user id), or null to use MFA_USER.DEVICE_ID. */
    public String getUserDeviceSql() {
        return userDeviceSql;
    }

    /** CBS query for the admin import: columns user code, mobile no, device id. Null = import not available. */
    public String getUserImportSql() {
        return userImportSql;
    }

    /** Admin page password (plain or sha256:<hex>); null = admin page disabled. Never printed. */
    public String getAdminPassword() {
        return adminPassword;
    }

    /** App codes offered on the admin page (mfa.admin.apps), upper case. */
    public java.util.List<String> getAdminApps() {
        return adminApps;
    }

    public String getQrEncryptorClass() {
        return qrEncryptorClass;
    }

    public String getQrEncryptorMethod() {
        return qrEncryptorMethod;
    }

    public String getQrEncryptorJar() {
        return qrEncryptorJar;
    }

    /** Base64 PKCS#8 RSA private key for the built-in LEGACY_QR encryptor (never printed). */
    public String getQrPrivateKey() {
        return qrPrivateKey;
    }

    public String getQrPrivateKeyFile() {
        return qrPrivateKeyFile;
    }

    public String getQrPayloadFormat() {
        return qrPayloadFormat;
    }

    public int getQrSizePx() {
        return qrSizePx;
    }

    @Override
    public String toString() {
        // Never print the password.
        return "MfaSettings{dbJndi=" + dbJndi + ", dbUrl=" + dbUrl + ", dbUser=" + dbUser
                + ", smsRetryMax=" + smsRetryMax
                + ", mobileFrom=" + (userMobileSql != null ? "mfa.user.mobile-sql" : "MFA_USER")
                + ", deviceFrom=" + (userDeviceSql != null ? "mfa.user.device-sql" : "MFA_USER")
                + ", admin=" + (adminPassword != null ? "enabled" : "disabled") + ", adminApps=" + adminApps
                + ", qrEncryptor=" + (qrPrivateKey != null ? "built-in RSA (key from properties)"
                : qrPrivateKeyFile != null ? "built-in RSA (key file " + qrPrivateKeyFile + ")"
                : "reflection " + qrEncryptorClass)
                + ", qrPayloadFormat=" + qrPayloadFormat + ", qrSizePx=" + qrSizePx + "}";
    }

    // ------------------------------------------------------------------ builder

    public static final class Builder {
        private String dbJndi;
        private String dbUrl;
        private String dbUser;
        private String dbPassword;
        private String dbDriver;
        private String smsOutwardNoSql;
        private String smsInsertSql;
        private int smsRetryMax = 5;
        private String userMobileSql;
        private String userDeviceSql;
        private String userImportSql;
        private String adminPassword;
        private String adminApps;
        private String qrEncryptorClass = "list.ValidationQRLogin";
        private String qrEncryptorMethod = "getValidation";
        private String qrEncryptorJar;
        private String qrPrivateKey;
        private String qrPrivateKeyFile;
        private String qrPayloadFormat;
        private int qrSizePx = 250;

        private Builder() {
        }

        public Builder dbJndi(String v) {
            dbJndi = v;
            return this;
        }

        public Builder dbUrl(String v) {
            dbUrl = v;
            return this;
        }

        public Builder dbUser(String v) {
            dbUser = v;
            return this;
        }

        public Builder dbPassword(String v) {
            dbPassword = v;
            return this;
        }

        /** JDBC driver class to load before DriverManager is used; defaults to Oracle's for jdbc:oracle: URLs. */
        public Builder dbDriver(String v) {
            dbDriver = v;
            return this;
        }

        public Builder smsOutwardNoSql(String v) {
            smsOutwardNoSql = v;
            return this;
        }

        /** Bind order is fixed: 1 = outward no, 2 = mobile no, 3 = message text. */
        public Builder smsInsertSql(String v) {
            smsInsertSql = v;
            return this;
        }

        public Builder smsRetryMax(int v) {
            smsRetryMax = v;
            return this;
        }

        /** e.g. SELECT REG_MOBILENO FROM POLY.CUSTOMERMASTER WHERE CUSTOMERID = (SELECT ... WHERE USM_CODE = ?) */
        public Builder userMobileSql(String v) {
            userMobileSql = v;
            return this;
        }

        /** e.g. SELECT USM_DEVICEID FROM POLY.USERSMSTR WHERE USM_CODE = ? */
        public Builder userDeviceSql(String v) {
            userDeviceSql = v;
            return this;
        }

        /** Admin import query, no ?: SELECT user code, mobile no, device id FROM ... (see db/import-users-from-cbs.sql). */
        public Builder userImportSql(String v) {
            userImportSql = v;
            return this;
        }

        /** Enables the admin page. Plain (min 12 chars, use ${MFA_ADMIN_PASSWORD}) or sha256:<hex of the password>. */
        public Builder adminPassword(String v) {
            adminPassword = v;
            return this;
        }

        /** Comma-separated app codes for the admin page, e.g. "EFT,AML". */
        public Builder adminApps(String v) {
            adminApps = v;
            return this;
        }

        public Builder qrEncryptorClass(String v) {
            qrEncryptorClass = v;
            return this;
        }

        public Builder qrEncryptorMethod(String v) {
            qrEncryptorMethod = v;
            return this;
        }

        public Builder qrEncryptorJar(String v) {
            qrEncryptorJar = v;
            return this;
        }

        /** Base64 PKCS#8 RSA private key: enables the built-in encryptor (no QRValidationApp.jar needed). */
        public Builder qrPrivateKey(String v) {
            qrPrivateKey = v;
            return this;
        }

        /** File with the key: raw Base64, PEM, or QRValidationApp's QRlogin.properties (validationdata=...). */
        public Builder qrPrivateKeyFile(String v) {
            qrPrivateKeyFile = v;
            return this;
        }

        /** Placeholders: {otp} {deviceId} {externalUserId} {appCode} {purpose} {challengeId}. */
        public Builder qrPayloadFormat(String v) {
            qrPayloadFormat = v;
            return this;
        }

        public Builder qrSizePx(int v) {
            qrSizePx = v;
            return this;
        }

        public MfaSettings build() {
            return new MfaSettings(this);
        }
    }

    // ------------------------------------------------------------------ helpers

    public static final String SHA256_PREFIX = "sha256:";
    public static final int MIN_ADMIN_PASSWORD = 12;

    private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([^}:]+)(?::([^}]*))?}");

    /** Trimmed value with ${...} resolved; null when the key is absent or blank. */
    private static String get(Properties p, String key) {
        String raw = p.getProperty(key);
        if (raw == null) {
            return null;
        }
        Matcher m = PLACEHOLDER.matcher(raw.trim());
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String name = m.group(1).trim();
            String value = System.getProperty(name);
            if (value == null) {
                value = System.getenv(name);
            }
            if (value == null) {
                value = m.group(2);
            }
            if (value == null) {
                throw new IllegalStateException("Property " + key + ": ${" + name
                        + "} is not set as a system property or environment variable");
            }
            m.appendReplacement(out, Matcher.quoteReplacement(value));
        }
        m.appendTail(out);
        return blankToNull(out.toString().trim());
    }

    /**
     * mfa.db.url with common Oracle mistakes fixed (see {@link OracleUrls}); a WARNING names the correction so the
     * file can be fixed too.
     */
    private static String dbUrl(String url) {
        if (url == null) {
            return null;
        }
        String fixed = OracleUrls.normalize(url);
        if (!fixed.regionMatches(true, 0, "jdbc:", 0, 5)) {
            throw new IllegalStateException("mfa.db.url must be a JDBC URL, e.g. "
                    + "jdbc:oracle:thin:@host:1521:SID or jdbc:oracle:thin:@//host:1521/SERVICE (got '" + url + "')");
        }
        if (!fixed.equals(url)) {
            LOG.log(System.Logger.Level.WARNING, "mfa.db.url '" + url + "' corrected to '" + fixed
                    + "'; put the corrected value in mfa.properties");
        }
        return fixed;
    }

    /** Optional lookup query: exactly one ? (the external user id). */
    private static String lookupSql(String v, String name) {
        String sql = blankToNull(v);
        if (sql != null && sql.chars().filter(ch -> ch == '?').count() != 1) {
            throw new IllegalStateException(name + " must have exactly one ? (bound to the user code), e.g. "
                    + "... WHERE USM_CODE = ?");
        }
        return sql;
    }

    private static int toInt(String v, String name) {
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Property " + name + " must be a number, got '" + v + "'");
        }
    }

    private static String require(String v, String name) {
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("Missing required property " + name);
        }
        return v.trim();
    }

    private static String blankToNull(String v) {
        return v == null || v.isBlank() ? null : v.trim();
    }
}
