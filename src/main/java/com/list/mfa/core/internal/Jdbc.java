package com.list.mfa.core.internal;

import com.list.mfa.core.ConnectionProvider;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.sql.Connection;
import java.sql.SQLException;

/** Connection and transaction helpers shared by MfaService and MfaAdmin. */
public final class Jdbc {

    private static final Logger LOG = System.getLogger(Jdbc.class.getName());

    private Jdbc() {
    }

    @FunctionalInterface
    public interface SqlWork<T> {
        T run(Connection tx) throws SQLException;
    }

    /** A connection in auto-commit mode (a host helper may hand one out with auto-commit off). */
    public static Connection open(ConnectionProvider db) throws SQLException {
        Connection c = db.getConnection();
        if (c == null) {
            throw new SQLException("ConnectionProvider returned null");
        }
        if (!c.getAutoCommit()) {
            c.setAutoCommit(true);
        }
        return c;
    }

    /** Runs work in one transaction on c: commit on success, rollback on any exception, then back to auto-commit. */
    public static <T> T inTx(Connection c, SqlWork<T> work) throws SQLException {
        c.setAutoCommit(false);
        try {
            T out = work.run(c);
            c.commit();
            return out;
        } catch (SQLException | RuntimeException e) {
            try {
                c.rollback();
            } catch (SQLException re) {
                e.addSuppressed(re);
            }
            throw e;
        } finally {
            try {
                c.setAutoCommit(true);
            } catch (SQLException e) {
                LOG.log(Level.WARNING, "Could not restore auto-commit: " + e.getMessage());
            }
        }
    }

    public static void closeQuietly(Connection c) {
        if (c != null) {
            try {
                c.close();
            } catch (SQLException e) {
                LOG.log(Level.WARNING, "Connection close failed: " + e.getMessage());
            }
        }
    }
}
