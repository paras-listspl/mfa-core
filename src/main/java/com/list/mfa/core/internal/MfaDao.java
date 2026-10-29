package com.list.mfa.core.internal;

import com.list.mfa.core.internal.Rows.AppAuth;
import com.list.mfa.core.internal.Rows.AuditEntry;
import com.list.mfa.core.internal.Rows.AuthConfig;
import com.list.mfa.core.internal.Rows.CbsUser;
import com.list.mfa.core.internal.Rows.Challenge;
import com.list.mfa.core.internal.Rows.UserAppConfig;
import com.list.mfa.core.internal.Rows.UserRow;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * All SQL for the MFA schema. Every method runs on the connection it is given, so calls made while that
 * connection is in a transaction join it.
 */
public class MfaDao {

    private static final Logger LOG = System.getLogger(MfaDao.class.getName());

    // ------------------------------------------------------------------ lookups

    /** The single enabled config row for (app, user code, purpose), joined with the MFA user. */
    public UserAppConfig findEnabledConfig(Connection c, String appCode, String userCode, String purpose)
            throws SQLException {
        String sql = "SELECT c.UAC_ID, c.USER_ID, c.APP_CODE, u.USER_CODE, c.PURPOSE, c.AUTH_TYPE, "
                + "       u.MOBILE_NO, u.DEVICE_ID, u.STATUS "
                + "  FROM MFA_USER_APP_CONFIG c JOIN MFA_USER u ON u.USER_ID = c.USER_ID "
                + " WHERE c.APP_CODE = ? AND u.USER_CODE = ? AND c.PURPOSE = ? AND c.AUTH_ENABLED = 'Y'";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, appCode);
            ps.setString(2, userCode);
            ps.setString(3, purpose);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new UserAppConfig(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getString(4),
                        rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9)) : null;
            }
        }
    }

    public AuthConfig findAuthConfig(Connection c, String authType) throws SQLException {
        String sql = "SELECT AUTH_TYPE, OTP_LENGTH, EXPIRY_SECONDS, MAX_ATTEMPTS, MSG_TEMPLATE, ENABLED "
                + "  FROM MFA_AUTH_CONFIG WHERE AUTH_TYPE = ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, authType);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new AuthConfig(rs.getString(1), rs.getInt(2), rs.getInt(3), rs.getInt(4),
                        rs.getString(5), "Y".equals(rs.getString(6))) : null;
            }
        }
    }

    /**
     * Runs a configured contact lookup (mfa.user.mobile-sql / device-sql) with the user code bound to its one ?.
     * First column of the first row, trimmed; null when there is no row or the value is blank.
     */
    public String lookupContact(Connection c, String sql, String externalUserId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, externalUserId);
            try (ResultSet rs = ps.executeQuery()) {
                String v = rs.next() ? rs.getString(1) : null;
                return v == null || v.isBlank() ? null : v.trim();
            }
        }
    }

    // ------------------------------------------------------------------ challenge

    public void insertChallenge(Connection c, Challenge ch) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO MFA_CHALLENGE (CHALLENGE_ID, UAC_ID, APP_CODE, EXTERNAL_USER_ID, PURPOSE, AUTH_TYPE, "
                        + "OTP_HASH, STATUS, ATTEMPTS, MAX_ATTEMPTS, CREATED_ON, EXPIRES_ON) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            ps.setString(1, ch.challengeId);
            ps.setLong(2, ch.uacId);
            ps.setString(3, ch.appCode);
            ps.setString(4, ch.externalUserId);
            ps.setString(5, ch.purpose);
            ps.setString(6, ch.authType);
            ps.setString(7, ch.otpHash);
            ps.setString(8, ch.status);
            ps.setInt(9, ch.attempts);
            ps.setInt(10, ch.maxAttempts);
            ps.setTimestamp(11, Timestamp.from(ch.createdOn));
            ps.setTimestamp(12, Timestamp.from(ch.expiresOn));
            ps.executeUpdate();
        }
    }

    /** Reads and row-locks the challenge; must be called inside a transaction. */
    public Challenge lockChallenge(Connection c, String challengeId) throws SQLException {
        String sql = "SELECT CHALLENGE_ID, UAC_ID, APP_CODE, EXTERNAL_USER_ID, PURPOSE, AUTH_TYPE, OTP_HASH, STATUS, "
                + "ATTEMPTS, MAX_ATTEMPTS, CREATED_ON, EXPIRES_ON, VERIFIED_ON "
                + "FROM MFA_CHALLENGE WHERE CHALLENGE_ID = ? FOR UPDATE";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, challengeId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                Timestamp verified = rs.getTimestamp(13);
                return new Challenge(rs.getString(1), rs.getLong(2), rs.getString(3), rs.getString(4), rs.getString(5),
                        rs.getString(6), rs.getString(7), rs.getString(8), rs.getInt(9), rs.getInt(10),
                        rs.getTimestamp(11).toInstant(), rs.getTimestamp(12).toInstant(),
                        verified == null ? null : verified.toInstant());
            }
        }
    }

    public void updateChallenge(Connection c, String challengeId, String status, int attempts, Instant verifiedOn)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "UPDATE MFA_CHALLENGE SET STATUS = ?, ATTEMPTS = ?, VERIFIED_ON = ? WHERE CHALLENGE_ID = ?")) {
            ps.setString(1, status);
            ps.setInt(2, attempts);
            if (verifiedOn == null) {
                ps.setNull(3, Types.TIMESTAMP);
            } else {
                ps.setTimestamp(3, Timestamp.from(verifiedOn));
            }
            ps.setString(4, challengeId);
            ps.executeUpdate();
        }
    }

    // ------------------------------------------------------------------ admin: users

    /** Users whose code contains filter (case-insensitive; blank = all), by code, at most limit, with their configs. */
    public List<UserRow> listUsers(Connection c, String filter, int limit) throws SQLException {
        String like = "%" + (filter == null ? "" : filter.trim().toUpperCase()) + "%";
        Map<Long, List<AppAuth>> auths = new LinkedHashMap<>();
        List<Object[]> users = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT * FROM (SELECT USER_ID, USER_CODE, MOBILE_NO, DEVICE_ID, STATUS FROM MFA_USER "
                        + "WHERE UPPER(USER_CODE) LIKE ? ORDER BY USER_CODE) WHERE ROWNUM <= ?")) {
            ps.setString(1, like);
            ps.setInt(2, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    users.add(new Object[]{rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                            rs.getString(5)});
                    auths.put(rs.getLong(1), new ArrayList<>());
                }
            }
        }
        if (!users.isEmpty()) {
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT c.USER_ID, c.APP_CODE, c.PURPOSE, c.AUTH_TYPE, c.AUTH_ENABLED FROM MFA_USER_APP_CONFIG c "
                            + "JOIN MFA_USER u ON u.USER_ID = c.USER_ID WHERE UPPER(u.USER_CODE) LIKE ? "
                            + "ORDER BY c.APP_CODE, c.PURPOSE")) {
                ps.setString(1, like);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        List<AppAuth> list = auths.get(rs.getLong(1));
                        if (list != null) {
                            list.add(new AppAuth(rs.getString(2), rs.getString(3), rs.getString(4),
                                    "Y".equals(rs.getString(5))));
                        }
                    }
                }
            }
        }
        List<UserRow> out = new ArrayList<>(users.size());
        for (Object[] u : users) {
            out.add(new UserRow((Long) u[0], (String) u[1], (String) u[2], (String) u[3], (String) u[4],
                    auths.get((Long) u[0])));
        }
        return out;
    }

    public int countUsers(Connection c) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT COUNT(*) FROM MFA_USER");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }

    /** App codes that have at least one config row. */
    public List<String> appCodes(Connection c) throws SQLException {
        List<String> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT DISTINCT APP_CODE FROM MFA_USER_APP_CONFIG ORDER BY APP_CODE");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(rs.getString(1));
            }
        }
        return out;
    }

    public Long findUserId(Connection c, String userCode) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT USER_ID FROM MFA_USER WHERE USER_CODE = ?")) {
            ps.setString(1, userCode);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : null;
            }
        }
    }

    /** USER_ID of every user whose code contains filter (case-insensitive; blank = all), as in listUsers. */
    public List<Long> userIds(Connection c, String filter) throws SQLException {
        List<Long> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT USER_ID FROM MFA_USER WHERE UPPER(USER_CODE) LIKE ?")) {
            ps.setString(1, "%" + (filter == null ? "" : filter.trim().toUpperCase()) + "%");
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getLong(1));
                }
            }
        }
        return out;
    }

    /** USER_CODE -> {USER_ID, MOBILE_NO, DEVICE_ID} for every MFA user (for the import). */
    public Map<String, Object[]> allUsers(Connection c) throws SQLException {
        Map<String, Object[]> out = new LinkedHashMap<>();
        try (PreparedStatement ps = c.prepareStatement("SELECT USER_CODE, USER_ID, MOBILE_NO, DEVICE_ID FROM MFA_USER");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.put(rs.getString(1), new Object[]{rs.getLong(2), rs.getString(3), rs.getString(4)});
            }
        }
        return out;
    }

    /** Runs mfa.user.import-sql: columns 1 = user code, 2 = mobile no, 3 = device id (values trimmed, blank = null). */
    public List<CbsUser> readCbsUsers(Connection c, String importSql) throws SQLException {
        List<CbsUser> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(importSql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(new CbsUser(clean(rs.getString(1)), clean(rs.getString(2)), clean(rs.getString(3))));
            }
        }
        return out;
    }

    public long insertUser(Connection c, CbsUser u) throws SQLException {
        long id = nextVal(c, "MFA_USER_SEQ");
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO MFA_USER (USER_ID, USER_CODE, MOBILE_NO, DEVICE_ID, "
                + "STATUS, CREATED_ON) VALUES (?, ?, ?, ?, 'A', ?)")) {
            ps.setLong(1, id);
            ps.setString(2, u.userCode);
            ps.setString(3, u.mobileNo);
            ps.setString(4, u.deviceId);
            ps.setTimestamp(5, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
        return id;
    }

    public void updateUserContacts(Connection c, long userId, String mobileNo, String deviceId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "UPDATE MFA_USER SET MOBILE_NO = ?, DEVICE_ID = ?, UPDATED_ON = ? WHERE USER_ID = ?")) {
            ps.setString(1, mobileNo);
            ps.setString(2, deviceId);
            ps.setTimestamp(3, Timestamp.from(Instant.now()));
            ps.setLong(4, userId);
            ps.executeUpdate();
        }
    }

    public void updateUserMobile(Connection c, long userId, String mobileNo) throws SQLException {
        updateUserColumn(c, userId, "MOBILE_NO", mobileNo);
    }

    public void updateUserDevice(Connection c, long userId, String deviceId) throws SQLException {
        updateUserColumn(c, userId, "DEVICE_ID", deviceId);
    }

    /** column is one of the two constants above, never user input. */
    private void updateUserColumn(Connection c, long userId, String column, String value) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "UPDATE MFA_USER SET " + column + " = ?, UPDATED_ON = ? WHERE USER_ID = ?")) {
            ps.setString(1, value);
            ps.setTimestamp(2, Timestamp.from(Instant.now()));
            ps.setLong(3, userId);
            ps.executeUpdate();
        }
    }

    public void setUserStatus(Connection c, long userId, String status) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "UPDATE MFA_USER SET STATUS = ?, UPDATED_ON = ? WHERE USER_ID = ?")) {
            ps.setString(1, status);
            ps.setTimestamp(2, Timestamp.from(Instant.now()));
            ps.setLong(3, userId);
            ps.executeUpdate();
        }
    }

    // ------------------------------------------------------------------ admin: app configs

    /** Creates or changes the (user, app, purpose) row. */
    public void upsertConfig(Connection c, long userId, String appCode, String purpose, String authType, boolean enabled)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE MFA_USER_APP_CONFIG SET AUTH_TYPE = ?, AUTH_ENABLED = ?, "
                + "UPDATED_ON = ? WHERE USER_ID = ? AND APP_CODE = ? AND PURPOSE = ?")) {
            ps.setString(1, authType);
            ps.setString(2, enabled ? "Y" : "N");
            ps.setTimestamp(3, Timestamp.from(Instant.now()));
            ps.setLong(4, userId);
            ps.setString(5, appCode);
            ps.setString(6, purpose);
            if (ps.executeUpdate() > 0) {
                return;
            }
        }
        insertConfig(c, userId, appCode, purpose, authType, enabled);
    }

    /** Switches the (user, app, purpose) row off, keeping its auth type. */
    public void disableConfig(Connection c, long userId, String appCode, String purpose) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE MFA_USER_APP_CONFIG SET AUTH_ENABLED = 'N', "
                + "UPDATED_ON = ? WHERE USER_ID = ? AND APP_CODE = ? AND PURPOSE = ?")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            ps.setLong(2, userId);
            ps.setString(3, appCode);
            ps.setString(4, purpose);
            ps.executeUpdate();
        }
    }

    /** Adds the (user, app, purpose) row only if there is none. True when added. */
    public boolean insertConfigIfMissing(Connection c, long userId, String appCode, String purpose, String authType)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT 1 FROM MFA_USER_APP_CONFIG WHERE USER_ID = ? AND APP_CODE = ? AND PURPOSE = ?")) {
            ps.setLong(1, userId);
            ps.setString(2, appCode);
            ps.setString(3, purpose);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return false;
                }
            }
        }
        insertConfig(c, userId, appCode, purpose, authType, true);
        return true;
    }

    private void insertConfig(Connection c, long userId, String appCode, String purpose, String authType,
                              boolean enabled) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO MFA_USER_APP_CONFIG (UAC_ID, USER_ID, APP_CODE, "
                + "PURPOSE, AUTH_TYPE, AUTH_ENABLED, CREATED_ON) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
            ps.setLong(1, nextVal(c, "MFA_UAC_SEQ"));
            ps.setLong(2, userId);
            ps.setString(3, appCode);
            ps.setString(4, purpose);
            ps.setString(5, authType);
            ps.setString(6, enabled ? "Y" : "N");
            ps.setTimestamp(7, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
    }

    private static long nextVal(Connection c, String sequence) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT " + sequence + ".NEXTVAL FROM DUAL");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static String clean(String v) {
        return v == null || v.isBlank() ? null : v.trim();
    }

    // ------------------------------------------------------------------ audit

    /**
     * Best effort: an audit failure is logged but never breaks the auth flow.
     * Call it with the connection back in auto-commit, so the row survives a business rollback.
     */
    public void audit(Connection c, AuditEntry a) {
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO MFA_AUDIT (AUDIT_ID, CHALLENGE_ID, APP_CODE, EXTERNAL_USER_ID, PURPOSE, AUTH_TYPE, "
                        + "EVENT, RESULT_CODE, CLIENT_IP, DETAILS, CREATED_ON) "
                        + "VALUES (MFA_AUDIT_SEQ.NEXTVAL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            ps.setString(1, a.challengeId);
            ps.setString(2, cut(a.appCode, 30));
            ps.setString(3, cut(a.externalUserId, 50));
            ps.setString(4, cut(a.purpose, 20));
            ps.setString(5, a.authType);
            ps.setString(6, a.event);
            ps.setString(7, a.resultCode);
            ps.setString(8, cut(a.clientIp, 45));
            ps.setString(9, cut(a.details, 500));
            ps.setTimestamp(10, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        } catch (SQLException | RuntimeException e) {
            LOG.log(Level.ERROR, "Audit insert failed for " + a, e);
        }
    }

    // ------------------------------------------------------------------ health

    public boolean ping(Connection c) {
        try (PreparedStatement ps = c.prepareStatement("SELECT 1 FROM DUAL");
             ResultSet rs = ps.executeQuery()) {
            return rs.next() && rs.getInt(1) == 1;
        } catch (SQLException e) {
            LOG.log(Level.WARNING, "DB ping failed: " + e.getMessage());
            return false;
        }
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
