package com.list.mfa.core;

import org.h2.jdbcx.JdbcDataSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

/** A fresh H2 (Oracle mode) database with db/schema.sql + db/seed.sql and a stub SMSBANK.SMSOUTQUEUE. */
final class TestDb implements AutoCloseable {

    static final String OUTWARD_NO_SQL = "SELECT NVL(MAX(SOQ_OUTWARDNO),0)+1 FROM SMSBANK.SMSOUTQUEUE";
    static final String INSERT_SQL = "INSERT INTO SMSBANK.SMSOUTQUEUE (SOQ_OUTWARDNO, SOQ_OUTWARDDT, SOQ_OUTWARDDTTM, "
            + "SOQ_MOBILENO, SOQ_MESSAGE, SOQ_PROCESSED) VALUES (?, SYSDATE, SYSTIMESTAMP, ?, ?, 'N')";

    /** The admin import query (same as samples/mfa.properties). */
    static final String IMPORT_SQL = "SELECT u.USM_CODE, TRIM(c.REG_MOBILENO), TRIM(u.USM_DEVICEID) "
            + "FROM POLY.USERSMSTR u LEFT JOIN POLY.CUSTOMERMASTER c ON c.CUSTOMERID = u.USM_CUSTCODE "
            + "WHERE TRIM(c.REG_MOBILENO) IS NOT NULL OR TRIM(u.USM_DEVICEID) IS NOT NULL";

    final JdbcDataSource ds = new JdbcDataSource();

    TestDb() throws SQLException {
        ds.setURL("jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=Oracle;DB_CLOSE_DELAY=-1");
        ds.setUser("sa");
        try (Connection c = ds.getConnection()) {
            runScript(c, "/com/list/mfa/core/db/schema.sql");
            runScript(c, "/com/list/mfa/core/db/seed.sql");
            exec(c, "CREATE SCHEMA SMSBANK");
            exec(c, "CREATE TABLE SMSBANK.SMSOUTQUEUE (SOQ_OUTWARDNO NUMBER(12) PRIMARY KEY, SOQ_OUTWARDDT DATE, "
                    + "SOQ_OUTWARDDTTM TIMESTAMP, SOQ_MOBILENO VARCHAR2(15), SOQ_MESSAGE VARCHAR2(500), "
                    + "SOQ_PROCESSED CHAR(1))");
        }
    }

    static MfaSettings.Builder settings() {
        return MfaSettings.builder()
                .smsOutwardNoSql(OUTWARD_NO_SQL)
                .smsInsertSql(INSERT_SQL)
                .qrPayloadFormat("{otp}|{deviceId}|{externalUserId}|{appCode}");
    }

    /**
     * Stub CBS: EFTUSER1 has a mobile (via customer C001), EFTUSER2 a device id (padded), NOMOB has neither.
     */
    void createPoly() throws SQLException {
        update("CREATE SCHEMA POLY");
        update("CREATE TABLE POLY.USERSMSTR (USM_CODE VARCHAR2(20), USM_CUSTCODE VARCHAR2(20), USM_DEVICEID VARCHAR2(100))");
        update("CREATE TABLE POLY.CUSTOMERMASTER (CUSTOMERID VARCHAR2(20), REG_MOBILENO VARCHAR2(15), REG_EMAILID VARCHAR2(100))");
        update("INSERT INTO POLY.USERSMSTR VALUES ('EFTUSER1', 'C001', NULL)");
        update("INSERT INTO POLY.USERSMSTR VALUES ('EFTUSER2', 'C002', ' CBS-DEVICE-77 ')");
        update("INSERT INTO POLY.USERSMSTR VALUES ('NOMOB', 'C009', '  ')");
        update("INSERT INTO POLY.CUSTOMERMASTER VALUES ('C001', '9822012345', 'a@b.c')");
    }

    void update(String sql, Object... args) throws SQLException {
        try (Connection c = ds.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            ps.executeUpdate();
        }
    }

    /** First column of the first row, or null. */
    Object query(String sql, Object... args) throws SQLException {
        try (Connection c = ds.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getObject(1) : null;
            }
        }
    }

    int count(String sql, Object... args) throws SQLException {
        return ((Number) query(sql, args)).intValue();
    }

    @Override
    public void close() throws SQLException {
        try (Connection c = ds.getConnection()) {
            exec(c, "SHUTDOWN");
        }
    }

    /** Runs a ;-separated script, dropping -- comments. */
    static void runScript(Connection c, String resource) throws SQLException {
        String text;
        try (InputStream in = TestDb.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing " + resource);
            }
            text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\\R")) {
            int dash = line.indexOf("--");
            sb.append(dash >= 0 ? line.substring(0, dash) : line).append('\n');
        }
        for (String stmt : sb.toString().split(";")) {
            if (!stmt.isBlank()) {
                exec(c, stmt.trim());
            }
        }
    }

    static void exec(Connection c, String sql) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.execute(sql);
        }
    }
}
