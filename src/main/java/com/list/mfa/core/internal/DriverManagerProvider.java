package com.list.mfa.core.internal;

import com.list.mfa.core.ConnectionProvider;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * mfa.db.url / user / password: a new physical connection per call (no pool). Fine for low volume;
 * use mfa.db.jndi or the app's own pool otherwise.
 *
 * <p>SID / service fallback: when an Oracle URL fails because the listener does not know the name in that form
 * (ORA-12505 for a SID, ORA-12514 for a service name), the same host, port and name are tried once in the other
 * form. If that works it is used from then on and a WARNING says which value to put in mfa.properties. Any other
 * error (wrong password, host down, ...) is thrown as is.
 */
public class DriverManagerProvider implements ConnectionProvider {

    private static final Logger LOG = System.getLogger(DriverManagerProvider.class.getName());

    private static final String ORACLE_DRIVER = "oracle.jdbc.OracleDriver";

    /** Opens a connection for a URL; DriverManager in production, a fake in tests. */
    interface Connector {
        Connection connect(String url, String user, String password) throws SQLException;
    }

    private final String configuredUrl;
    private final String user;
    private final String password;
    private final Connector connector;
    /** The URL that works; starts as the configured one and switches at most once to its other form. */
    private volatile String url;

    public DriverManagerProvider(String url, String user, String password, String driverClass) {
        this(url, user, password, DriverManager::getConnection);
        String driver = driverClass != null ? driverClass : url.startsWith("jdbc:oracle:") ? ORACLE_DRIVER : null;
        if (driver != null) {
            loadDriver(driver);
        }
    }

    DriverManagerProvider(String url, String user, String password, Connector connector) {
        this.configuredUrl = url;
        this.url = url;
        this.user = user;
        this.password = password;
        this.connector = connector;
    }

    @Override
    public Connection getConnection() throws SQLException {
        String current = url;
        try {
            return connector.connect(current, user, password);
        } catch (SQLException e) {
            if (!current.equals(configuredUrl) || !OracleUrls.isUnknownName(e)) {
                throw e;
            }
            String other = OracleUrls.alternate(current);
            if (other == null) {
                throw e;
            }
            try {
                Connection c = connector.connect(other, user, password);
                url = other;
                LOG.log(Level.WARNING, "mfa.db.url '" + configuredUrl + "' failed (" + firstLine(e)
                        + "); connected with '" + other + "' instead and will keep using it. "
                        + "Put mfa.db.url=" + other + " in mfa.properties");
                return c;
            } catch (SQLException e2) {
                if (e2 != e) {
                    e.addSuppressed(e2);
                }
                throw e;
            }
        }
    }

    /** The URL in use now (the configured one, or its other form after a fallback). */
    public String getUrl() {
        return url;
    }

    private static String firstLine(Throwable e) {
        String m = String.valueOf(e.getMessage());
        int nl = m.indexOf('\n');
        return nl < 0 ? m : m.substring(0, nl);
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
        return "DriverManager[" + url + (url.equals(configuredUrl) ? "" : " (fallback from " + configuredUrl + ")")
                + ", user=" + user + "]";
    }
}
