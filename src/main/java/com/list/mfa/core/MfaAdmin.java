package com.list.mfa.core;

import com.list.mfa.core.internal.Jdbc;
import com.list.mfa.core.internal.MfaDao;
import com.list.mfa.core.internal.Rows.AppAuth;
import com.list.mfa.core.internal.Rows.AuditEntry;
import com.list.mfa.core.internal.Rows.CbsUser;
import com.list.mfa.core.internal.Rows.UserRow;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import static com.list.mfa.core.internal.Jdbc.closeQuietly;
import static com.list.mfa.core.internal.Jdbc.inTx;

/**
 * Admin operations behind the admin page: who is enrolled for which app with which factor, user status, and the
 * import of users from CBS. Thread-safe; get it with {@link Mfa#admin()}.
 *
 * <p>Every change writes an MFA_AUDIT row (EVENT ADMIN_*). Bad input throws IllegalArgumentException, a database
 * problem IllegalStateException; the message is safe to show on the page.
 */
public class MfaAdmin {

    private static final Logger LOG = System.getLogger(MfaAdmin.class.getName());

    /** Auth types the admin page can assign (EMAIL_OTP / BIOMETRIC are not implemented). */
    public static final List<String> AUTH_TYPES = List.of("SMS_OTP", "LEGACY_QR", "NO_AUTH");
    public static final List<String> PURPOSES = List.of(MfaService.LOGIN, MfaService.AUTHORIZE);

    private static final Pattern APP_CODE = Pattern.compile("^[A-Z0-9_\\-]{1,30}$");
    private static final Pattern MOBILE = Pattern.compile("^(\\+[0-9]{10,14}|[0-9]{10,15})$");
    private static final Pattern DEVICE = Pattern.compile("^[A-Za-z0-9._:\\-]+$");
    private static final long WRONG_PASSWORD_DELAY_MS = 2000;

    private final ConnectionProvider db;
    private final MfaSettings settings;
    private final MfaDao dao = new MfaDao();

    public MfaAdmin(ConnectionProvider db, MfaSettings settings) {
        this.db = Objects.requireNonNull(db, "connection provider");
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    // =================================================================== password

    /** False when mfa.admin.password is not set: the admin page must refuse everything. */
    public boolean isEnabled() {
        return settings.getAdminPassword() != null;
    }

    /**
     * Constant-time check against mfa.admin.password (plain, or sha256:&lt;hex&gt;). A wrong password is audited and
     * delayed by 2 seconds.
     */
    public boolean checkPassword(String attempt, String clientIp) {
        String configured = settings.getAdminPassword();
        boolean ok = false;
        if (configured != null && attempt != null) {
            byte[] given = sha256(attempt);
            byte[] expected = configured.startsWith(MfaSettings.SHA256_PREFIX)
                    ? hexToBytes(configured.substring(MfaSettings.SHA256_PREFIX.length()))
                    : sha256(configured);
            ok = MessageDigest.isEqual(given, expected);
        }
        audit(null, null, null, null, "ADMIN_LOGIN", ok ? "OK" : "FAILED", clientIp, null);
        if (!ok) {
            try {
                Thread.sleep(WRONG_PASSWORD_DELAY_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return ok;
    }

    // =================================================================== read

    /** Users whose code contains filter (blank = all), ordered by code, at most limit. */
    public List<User> listUsers(String filter, int limit) {
        return withConnection(c -> {
            List<User> out = new ArrayList<>();
            for (UserRow r : dao.listUsers(c, filter, Math.max(1, Math.min(limit, 1000)))) {
                out.add(new User(r));
            }
            return out;
        });
    }

    public int countUsers() {
        return withConnection(dao::countUsers);
    }

    /** mfa.admin.apps plus every app code already in use, sorted. */
    public List<String> appCodes() {
        return withConnection(c -> {
            Set<String> all = new java.util.TreeSet<>(settings.getAdminApps());
            all.addAll(dao.appCodes(c));
            return new ArrayList<>(all);
        });
    }

    public boolean isImportAvailable() {
        return settings.getUserImportSql() != null;
    }

    // =================================================================== change

    /**
     * Sets the factor a user gets for app + purpose. authType null (or "") = not enrolled: the row stays, disabled,
     * and the login fails with USER_NOT_ENROLLED.
     */
    public void setAuth(String userCode, String appCode, String purpose, String authType, String clientIp) {
        String user = requireUser(userCode);
        String app = requireApp(appCode);
        String purp = requirePurpose(purpose);
        String type = optionalAuthType(authType);
        withConnection(c -> {
            long id = userId(c, user);
            if (type == null) {
                // Keep the row (and its auth type) for history; only switch it off. No row = already not enrolled.
                dao.disableConfig(c, id, app, purp);
            } else {
                dao.upsertConfig(c, id, app, purp, type, true);
            }
            dao.audit(c, new AuditEntry(null, app, user, purp, type, "ADMIN_SET_AUTH", "OK", clientIp,
                    type == null ? "disabled" : "set " + type));
            return null;
        });
    }

    /**
     * {@link #setAuth} for every user whose code contains filter (case-insensitive; blank = all users), in one
     * transaction, e.g. to put everyone on NO_AUTH for an app. Users without a row for app + purpose get one.
     *
     * @return the number of users changed
     */
    public int setAuthForAll(String filter, String appCode, String purpose, String authType, String clientIp) {
        String app = requireApp(appCode);
        String purp = requirePurpose(purpose);
        String type = optionalAuthType(authType);
        String f = filter == null ? "" : filter.trim();
        int count = withConnection(c -> inTx(c, tx -> {
            List<Long> ids = dao.userIds(tx, f);
            for (long id : ids) {
                if (type == null) {
                    dao.disableConfig(tx, id, app, purp);
                } else {
                    dao.upsertConfig(tx, id, app, purp, type, true);
                }
            }
            dao.audit(tx, new AuditEntry(null, app, null, purp, type, "ADMIN_BULK_AUTH", "OK", clientIp,
                    (type == null ? "disabled" : "set " + type) + " for " + ids.size() + " users"
                            + (f.isEmpty() ? "" : " matching " + f)));
            return ids.size();
        }));
        LOG.log(Level.INFO, "MFA bulk auth " + app + "/" + purp + " -> " + type + ": " + count + " users");
        return count;
    }

    /** Activates or deactivates a user for every app (an inactive user fails with USER_INACTIVE). */
    public void setStatus(String userCode, boolean active, String clientIp) {
        String user = requireUser(userCode);
        withConnection(c -> {
            dao.setUserStatus(c, userId(c, user), active ? "A" : "I");
            dao.audit(c, new AuditEntry(null, null, user, null, null, "ADMIN_STATUS", "OK", clientIp,
                    active ? "active" : "inactive"));
            return null;
        });
    }

    /**
     * Adds a user (active, not enrolled) with neither a mobile no nor a device id, e.g. for NO_AUTH: the user can then
     * be enrolled like any other. An SMS_OTP / LEGACY_QR login still needs a live value or one set later.
     */
    public void addUser(String userCode, String clientIp) {
        String user = requireUser(userCode);
        withConnection(c -> {
            if (dao.findUserId(c, user) != null) {
                throw new IllegalArgumentException("User " + user + " already exists");
            }
            dao.insertUser(c, new CbsUser(user, null, null));
            dao.audit(c, new AuditEntry(null, null, user, null, null, "ADMIN_ADD_USER", "OK", clientIp,
                    "no mobile / device"));
            return null;
        });
    }

    /**
     * Sets the mobile no stored on MFA_USER (used when CBS has none). Refused when mfa.user.mobile-sql returns a value,
     * because that value is the one used at login. Creates the user (active, not enrolled) when the code is not in MFA
     * yet. Digits only, optional leading +, 10-15 characters; spaces and dashes are dropped.
     */
    public void setMobile(String userCode, String mobileNo, String clientIp) {
        String user = requireUser(userCode);
        String mobile = mobileNo == null ? "" : mobileNo.replaceAll("[\\s\\-]", "");
        if (!MOBILE.matcher(mobile).matches()) {
            throw new IllegalArgumentException("Mobile no must be 10-15 digits (optional leading +)");
        }
        saveContact(user, mobile, null, clientIp);
    }

    /**
     * Sets the QR device id stored on MFA_USER (used when source has none). Refused and creates the user like
     * {@link #setMobile}, with mfa.user.device-sql as the live source.
     */
    public void setDevice(String userCode, String deviceId, String clientIp) {
        String user = requireUser(userCode);
        String device = deviceId == null ? "" : deviceId.trim();
        if (device.isEmpty() || device.length() > 100 || !DEVICE.matcher(device).matches()) {
            throw new IllegalArgumentException("Device id is required (max 100, letters/digits/._:-)");
        }
        saveContact(user, null, device, clientIp);
    }

    private void saveContact(String user, String mobile, String device, String clientIp) {
        String lookupSql = mobile != null ? settings.getUserMobileSql() : settings.getUserDeviceSql();
        withConnection(c -> {
            if (hasLiveValue(c, lookupSql, user)) {
                throw new IllegalArgumentException((mobile != null ? "Mobile no" : "Device id") + " for " + user
                        + " comes from the source system and can't be changed here. Update it there.");
            }
            Long id = dao.findUserId(c, user);
            boolean created = id == null;
            if (created) {
                dao.insertUser(c, new CbsUser(user, mobile, device));
            } else if (mobile != null) {
                dao.updateUserMobile(c, id, mobile);
            } else {
                dao.updateUserDevice(c, id, device);
            }
            dao.audit(c, new AuditEntry(null, null, user, null, null, "ADMIN_SET_CONTACT", "OK", clientIp,
                    (created ? "user added, " : "") + (mobile != null ? "mobile " + MfaService.mask(mobile)
                            : "device " + device)));
            return null;
        });
    }

    /** A failing lookup counts as no value: the login falls back to MFA_USER then too. */
    private boolean hasLiveValue(Connection c, String lookupSql, String user) {
        if (lookupSql == null) {
            return false;
        }
        try {
            return dao.lookupContact(c, lookupSql, user) != null;
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "Contact lookup failed for user " + user + ", saving MFA_USER value", e);
            return false;
        }
    }

    // =================================================================== import

    /** Counts from {@link #importFromCbs}. */
    public static final class ImportResult {
        private final int read;
        private final int inserted;
        private final int updated;
        private final int unchanged;
        private final int skipped;
        private final int enrolled;

        ImportResult(int read, int inserted, int updated, int unchanged, int skipped, int enrolled) {
            this.read = read;
            this.inserted = inserted;
            this.updated = updated;
            this.unchanged = unchanged;
            this.skipped = skipped;
            this.enrolled = enrolled;
        }

        public int getRead() {
            return read;
        }

        public int getInserted() {
            return inserted;
        }

        public int getUpdated() {
            return updated;
        }

        public int getUnchanged() {
            return unchanged;
        }

        /** Blank user code, no mobile and no device, too long, or listed twice. */
        public int getSkipped() {
            return skipped;
        }

        public int getEnrolled() {
            return enrolled;
        }

        @Override
        public String toString() {
            return "read=" + read + " inserted=" + inserted + " updated=" + updated + " unchanged=" + unchanged
                    + " skipped=" + skipped + " enrolled=" + enrolled;
        }
    }

    /**
     * Runs mfa.user.import-sql (user code, mobile no, device id) and brings MFA_USER in line, in one transaction:
     * new codes are added as active, existing ones get the CBS mobile / device (status kept). Rows with neither a
     * mobile nor a device are skipped, as are duplicates (first row wins).
     *
     * @param enrollApp     optional: also enrol each imported user for this app, but only where the user has no row
     *                      for app + purpose yet
     * @param enrollPurpose LOGIN (default) or AUTHORIZE
     */
    public ImportResult importFromCbs(String enrollApp, String enrollPurpose, String clientIp) {
        return importFromCbs(enrollApp, enrollPurpose, null, clientIp);
    }

    /**
     * {@link #importFromCbs(String, String, String)} with the factor new enrolments get.
     *
     * @param enrollAuthType one of {@link #AUTH_TYPES}, e.g. NO_AUTH; blank = QR if a device id is known, else SMS
     */
    public ImportResult importFromCbs(String enrollApp, String enrollPurpose, String enrollAuthType,
                                      String clientIp) {
        String importSql = settings.getUserImportSql();
        if (importSql == null) {
            throw new IllegalStateException("Import is not configured (mfa.user.import-sql)");
        }
        String app = enrollApp == null || enrollApp.isBlank() ? null : requireApp(enrollApp);
        String purp = app == null ? null
                : requirePurpose(enrollPurpose == null || enrollPurpose.isBlank() ? MfaService.LOGIN : enrollPurpose);
        String fixedType = optionalAuthType(enrollAuthType);
        ImportResult result = withConnection(c -> {
            List<CbsUser> rows = dao.readCbsUsers(c, importSql);
            Map<String, Object[]> existing = dao.allUsers(c);
            return inTx(c, tx -> {
                int inserted = 0, updated = 0, unchanged = 0, skipped = 0, enrolled = 0;
                Set<String> seen = new HashSet<>();
                for (CbsUser u : rows) {
                    if (u.userCode == null || (u.mobileNo == null && u.deviceId == null) || u.userCode.length() > 50
                            || len(u.mobileNo) > 15 || len(u.deviceId) > 100 || !seen.add(u.userCode)) {
                        skipped++;
                        continue;
                    }
                    Object[] e = existing.get(u.userCode);
                    long id;
                    String device = u.deviceId;
                    if (e == null) {
                        id = dao.insertUser(tx, u);
                        inserted++;
                    } else {
                        id = (Long) e[0];
                        // CBS wins where it has a value; a number entered on the admin page survives a CBS blank.
                        String mobile = u.mobileNo != null ? u.mobileNo : (String) e[1];
                        device = u.deviceId != null ? u.deviceId : (String) e[2];
                        if (Objects.equals(mobile, e[1]) && Objects.equals(device, e[2])) {
                            unchanged++;
                        } else {
                            dao.updateUserContacts(tx, id, mobile, device);
                            updated++;
                        }
                    }
                    String type = fixedType != null ? fixedType : device != null ? "LEGACY_QR" : "SMS_OTP";
                    if (app != null && dao.insertConfigIfMissing(tx, id, app, purp, type)) {
                        enrolled++;
                    }
                }
                return new ImportResult(rows.size(), inserted, updated, unchanged, skipped, enrolled);
            });
        });
        audit(null, app, null, purp, "ADMIN_IMPORT", "OK", clientIp,
                result + (app != null && fixedType != null ? " as " + fixedType : ""));
        LOG.log(Level.INFO, "MFA import from CBS: " + result);
        return result;
    }

    // =================================================================== user view

    /** A user as shown on the admin page. */
    public static final class User {
        private final String userCode;
        private final String mobileNo;
        private final String deviceId;
        private final boolean active;
        private final List<AppAuth> auths;

        User(UserRow r) {
            this.userCode = r.userCode;
            this.mobileNo = r.mobileNo;
            this.deviceId = r.deviceId;
            this.active = "A".equals(r.status);
            this.auths = Collections.unmodifiableList(r.auths);
        }

        public String getUserCode() {
            return userCode;
        }

        public String getMaskedMobile() {
            return mobileNo == null ? null : MfaService.mask(mobileNo);
        }

        public String getDeviceId() {
            return deviceId;
        }

        public boolean isActive() {
            return active;
        }

        /** The factor for app + purpose, or null when not enrolled (no row, or disabled). */
        public String authFor(String appCode, String purpose) {
            for (AppAuth a : auths) {
                if (a.appCode.equals(appCode) && a.purpose.equals(purpose)) {
                    return a.enabled ? a.authType : null;
                }
            }
            return null;
        }
    }

    // =================================================================== helpers

    @FunctionalInterface
    private interface Work<T> {
        T run(Connection c) throws SQLException;
    }

    private <T> T withConnection(Work<T> work) {
        Connection c = null;
        try {
            c = Jdbc.open(db);
            return work.run(c);
        } catch (SQLException e) {
            LOG.log(Level.ERROR, "MFA admin database error", e);
            throw new IllegalStateException("Database error: " + e.getMessage(), e);
        } finally {
            closeQuietly(c);
        }
    }

    private long userId(Connection c, String userCode) throws SQLException {
        Long id = dao.findUserId(c, userCode);
        if (id == null) {
            throw new IllegalArgumentException("No MFA user " + userCode + " (import or add it first)");
        }
        return id;
    }

    private void audit(String challengeId, String app, String user, String purpose, String event, String result,
                       String clientIp, String details) {
        Connection c = null;
        try {
            c = Jdbc.open(db);
            dao.audit(c, new AuditEntry(challengeId, app, user, purpose, null, event, result, clientIp, details));
        } catch (SQLException | RuntimeException e) {
            LOG.log(Level.ERROR, "Admin audit skipped: " + event, e);
        } finally {
            closeQuietly(c);
        }
    }

    private static String requireUser(String userCode) {
        String u = userCode == null ? "" : userCode.trim();
        if (u.isEmpty() || u.length() > 50) {
            throw new IllegalArgumentException("User code is required (max 50)");
        }
        return u;
    }

    private static String requireApp(String appCode) {
        String a = appCode == null ? "" : appCode.trim().toUpperCase(Locale.ROOT);
        if (!APP_CODE.matcher(a).matches()) {
            throw new IllegalArgumentException("App code is required (max 30, letters/digits/_/-)");
        }
        return a;
    }

    private static String requirePurpose(String purpose) {
        String p = purpose == null ? "" : purpose.trim().toUpperCase(Locale.ROOT);
        if (!PURPOSES.contains(p)) {
            throw new IllegalArgumentException("Purpose must be one of " + PURPOSES);
        }
        return p;
    }

    /** Null for blank, else one of AUTH_TYPES (upper-cased). */
    private static String optionalAuthType(String authType) {
        String t = authType == null || authType.isBlank() ? null : authType.trim().toUpperCase(Locale.ROOT);
        if (t != null && !AUTH_TYPES.contains(t)) {
            throw new IllegalArgumentException("Auth type must be one of " + AUTH_TYPES);
        }
        return t;
    }

    private static int len(String s) {
        return s == null ? 0 : s.length();
    }

    private static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] hexToBytes(String hex) {
        String h = hex.trim().toLowerCase(Locale.ROOT);
        if (h.length() != 64 || !h.matches("[0-9a-f]+")) {
            return new byte[0];   // never equals a digest
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            out[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
