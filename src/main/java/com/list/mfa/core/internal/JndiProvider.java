package com.list.mfa.core.internal;

import com.list.mfa.core.ConnectionProvider;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;

/** mfa.db.jndi, e.g. java:comp/env/jdbc/MFA (a Tomcat context.xml Resource). Looked up once, on first use. */
public class JndiProvider implements ConnectionProvider {

    private final String name;
    private volatile DataSource dataSource;

    public JndiProvider(String name) {
        this.name = name;
    }

    @Override
    public Connection getConnection() throws SQLException {
        DataSource ds = dataSource;
        if (ds == null) {
            synchronized (this) {
                if (dataSource == null) {
                    dataSource = lookup();
                }
                ds = dataSource;
            }
        }
        return ds.getConnection();
    }

    private DataSource lookup() throws SQLException {
        try {
            Object found = new InitialContext().lookup(name);
            if (!(found instanceof DataSource)) {
                throw new SQLException("JNDI name " + name + " is not a DataSource: " + found);
            }
            return (DataSource) found;
        } catch (NamingException e) {
            throw new SQLException("JNDI lookup failed for " + name, e);
        }
    }

    @Override
    public String toString() {
        return "JNDI[" + name + "]";
    }
}
