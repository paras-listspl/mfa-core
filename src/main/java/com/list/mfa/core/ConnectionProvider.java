package com.list.mfa.core;

import java.sql.Connection;
import java.sql.SQLException;

/**
 * Where the library gets its JDBC connections (MFA schema). Every connection taken is closed by the
 * library, so a pooled one goes back to the pool.
 *
 * <pre>
 *     ConnectionProvider db = () -&gt; DBConnection.getConnection();   // the app's own helper
 *     ConnectionProvider db = dataSource::getConnection;             // any DataSource / pool
 * </pre>
 */
@FunctionalInterface
public interface ConnectionProvider {

    Connection getConnection() throws SQLException;
}
