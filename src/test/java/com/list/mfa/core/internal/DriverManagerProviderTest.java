package com.list.mfa.core.internal;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DriverManagerProviderTest {

    private static final String SID = "jdbc:oracle:thin:@172.21.80.121:1521:vitthal";
    private static final String SERVICE = "jdbc:oracle:thin:@//172.21.80.121:1521/vitthal";

    private static final Connection CONN = (Connection) Proxy.newProxyInstance(
            Connection.class.getClassLoader(), new Class<?>[]{Connection.class}, (p, m, a) -> null);

    /** Accepts only the given URL; others fail with the given listener error. */
    private static final class FakeDb implements DriverManagerProvider.Connector {
        final String accepts;
        final SQLException otherwise;
        final List<String> tried = new ArrayList<>();

        FakeDb(String accepts, SQLException otherwise) {
            this.accepts = accepts;
            this.otherwise = otherwise;
        }

        @Override
        public Connection connect(String url, String user, String password) throws SQLException {
            tried.add(url);
            if (url.equals(accepts)) {
                return CONN;
            }
            throw otherwise;
        }
    }

    private static SQLException listener(String ora) {
        // ojdbc reports listener errors as an IO error whose text carries the ORA code.
        return new SQLException("Listener refused the connection with the following error:\n" + ora
                + ", TNS:listener does not currently know of the requested name", "66000", 17002);
    }

    @Test
    void configuredUrlThatWorksIsUsedWithoutRetry() throws SQLException {
        FakeDb db = new FakeDb(SID, listener("ORA-12505"));
        DriverManagerProvider p = new DriverManagerProvider(SID, "MFA_APP", "x", db);
        assertSame(CONN, p.getConnection());
        assertEquals(List.of(SID), db.tried);
    }

    @Test
    void sidUnknownFallsBackToServiceAndSticks() throws SQLException {
        FakeDb db = new FakeDb(SERVICE, listener("ORA-12505"));
        DriverManagerProvider p = new DriverManagerProvider(SID, "MFA_APP", "x", db);
        assertSame(CONN, p.getConnection());
        assertEquals(SERVICE, p.getUrl());
        assertTrue(p.toString().contains("fallback from " + SID), p.toString());
        db.tried.clear();
        assertSame(CONN, p.getConnection());
        assertEquals(List.of(SERVICE), db.tried, "later calls go straight to the working form");
    }

    @Test
    void serviceUnknownFallsBackToSid() throws SQLException {
        FakeDb db = new FakeDb(SID, new SQLException("ORA-12514, TNS:listener does not currently know of service", "66000", 12514));
        DriverManagerProvider p = new DriverManagerProvider(SERVICE, "MFA_APP", "x", db);
        assertSame(CONN, p.getConnection());
        assertEquals(SID, p.getUrl());
    }

    @Test
    void addressParseFailureFallsBackToSid() throws SQLException {
        // Live, ojdbc6: @//host:1521/vitthal -> "IO Error: NL Exception was generated"; the SID form works.
        SQLException nl = new SQLException("IO Error: NL Exception was generated", "08006", 17002,
                new Exception("oracle.net.ns.NetException: NL Exception was generated"));
        FakeDb db = new FakeDb(SID, nl);
        DriverManagerProvider p = new DriverManagerProvider(SERVICE, "MFA_APP", "x", db);
        assertSame(CONN, p.getConnection());
        assertEquals(SID, p.getUrl());
        assertEquals(List.of(SERVICE, SID), db.tried);
    }

    @Test
    void hostDownIsNotRetried() {
        FakeDb db = new FakeDb(SID, new SQLException(
                "IO Error: The Network Adapter could not establish the connection", "08006", 17002));
        DriverManagerProvider p = new DriverManagerProvider(SERVICE, "MFA_APP", "x", db);
        assertThrows(SQLException.class, p::getConnection);
        assertEquals(List.of(SERVICE), db.tried);
    }

    @Test
    void otherErrorsAreNotRetried() {
        FakeDb db = new FakeDb(SERVICE, new SQLException("ORA-01017: invalid username/password", "72000", 1017));
        DriverManagerProvider p = new DriverManagerProvider(SID, "MFA_APP", "x", db);
        SQLException e = assertThrows(SQLException.class, p::getConnection);
        assertEquals(1017, e.getErrorCode());
        assertEquals(List.of(SID), db.tried);
    }

    @Test
    void bothFormsFailingThrowsTheOriginalWithTheOtherSuppressed() {
        List<String> tried = new ArrayList<>();
        DriverManagerProvider.Connector fresh = (url, u, pw) -> {
            tried.add(url);
            throw listener(url.contains("//") ? "ORA-12514" : "ORA-12505");
        };
        DriverManagerProvider p = new DriverManagerProvider(SID, "MFA_APP", "x", fresh);
        SQLException e = assertThrows(SQLException.class, p::getConnection);
        assertTrue(e.getMessage().contains("ORA-12505"), "the configured URL's error is the one thrown");
        assertEquals(1, e.getSuppressed().length);
        assertTrue(e.getSuppressed()[0].getMessage().contains("ORA-12514"));
        FakeDb db = new FakeDb(null, null);
        db.tried.addAll(tried);
        assertEquals(List.of(SID, SERVICE), db.tried);
        assertEquals(SID, p.getUrl());
    }

    @Test
    void nonOracleUrlsAreNeverRetried() {
        String h2 = "jdbc:h2:mem:x";
        FakeDb db = new FakeDb("nothing", listener("ORA-12505"));
        DriverManagerProvider p = new DriverManagerProvider(h2, "sa", "", db);
        assertThrows(SQLException.class, p::getConnection);
        assertEquals(List.of(h2), db.tried);
    }

    @Test
    void alternateSwapsForms() {
        assertEquals(SERVICE, OracleUrls.alternate(SID));
        assertEquals(SID, OracleUrls.alternate(SERVICE));
        assertNotNull(OracleUrls.alternate("172.21.80.121:1521:vitthal"));
        assertEquals(null, OracleUrls.alternate("jdbc:h2:mem:x"));
    }
}
