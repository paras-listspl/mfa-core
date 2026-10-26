package com.list.mfa.core.internal;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;

/**
 * Queues an SMS by inserting into SMSBANK.SMSOUTQUEUE. Runs on the caller's connection (in its transaction),
 * so the OTP row and the SMS row commit (or roll back) together.
 * SOQ_OUTWARDNO is unique; a collision (ORA-00001) is retried with a fresh number.
 */
public class SmsSender {

    private static final Logger LOG = System.getLogger(SmsSender.class.getName());

    private final String outwardNoSql;
    private final String insertSql;
    private final int maxRetries;

    public SmsSender(String outwardNoSql, String insertSql, int maxRetries) {
        this.outwardNoSql = outwardNoSql;
        this.insertSql = insertSql;
        this.maxRetries = Math.max(1, maxRetries);
    }

    public void send(Connection c, String mobileNo, String message) throws SQLException {
        for (int attempt = 1; ; attempt++) {
            long outwardNo = nextOutwardNo(c);
            try (PreparedStatement ps = c.prepareStatement(insertSql)) {
                ps.setLong(1, outwardNo);
                ps.setString(2, mobileNo);
                ps.setString(3, message);
                ps.executeUpdate();
                return;
            } catch (SQLException e) {
                if (!isDuplicateKey(e) || attempt >= maxRetries) {
                    throw e;
                }
                LOG.log(Level.INFO, "SMSOUTQUEUE outward no {0} collided, retry {1}", outwardNo, attempt);
            }
        }
    }

    private long nextOutwardNo(Connection c) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(outwardNoSql);
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                throw new SQLException("mfa.sms.outward-no-sql returned no row");
            }
            return rs.getLong(1);
        }
    }

    /** Unique-key violation only: ORA-00001 on Oracle, SQLState 23505 elsewhere (not NOT NULL / FK errors). */
    static boolean isDuplicateKey(SQLException e) {
        return e instanceof SQLIntegrityConstraintViolationException
                && (e.getErrorCode() == 1 || "23505".equals(e.getSQLState()));
    }
}
