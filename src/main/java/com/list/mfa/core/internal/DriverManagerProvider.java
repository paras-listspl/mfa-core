package com.list.mfa.core.internal;

import com.list.mfa.core.ConnectionProvider;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * mfa.db.url / user / password: a new physical connection per call (no pool). Fine for low volume;
 * use mfa.db.jndi or the app's own pool otherwise.
 */
public class DriverManagerProvider implements ConnectionProvider {

    private static final String ORACLE_DRIVER = "oracle.jdbc.OracleDriver";

    private final String url;
    private final String user;
    private final String password;

    public DriverManagerProvider(String url, String user, String password, String driverClass) {
        this.url = url;
        this.user = user;
        this.password = password;
        String driver = driverClass != null ? driverClass : url.startsWith("jdbc:oracle:") ? ORACLE_DRIVER : null;
        if (driver != null) {
            loadDriver(driver);
        }
    }

    @Override
    public Connection getConnection() throws SQLException {
        return DriverManager.getConnection(url, user, password);
    }

    /**
     * In a web app the driver jar sits in WEB-INF/lib, which DriverManager's automatic driver discovery does not
     * always see (it may have run earlier, from Tomcat's own class loader). Loading the class registers it.
     */
    private static void loadDriver(String driverClass) {
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        try {
            Class.forName(driverClass, true, cl != null ? cl : DriverManagerProvider.class.getClassLoader());
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException("JDBC driver " + driverClass
                    + " not found: put the driver jar (e.g. ojdbc11.jar) in WEB-INF/lib", e);
        }
    }

    @Override
    public String toString() {
        return "DriverManager[" + url + ", user=" + user + "]";
    }
}
