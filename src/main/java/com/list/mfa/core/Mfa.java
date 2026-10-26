package com.list.mfa.core;

import com.list.mfa.core.internal.DriverManagerProvider;
import com.list.mfa.core.internal.JndiProvider;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * One shared {@link MfaService} per web app, for JSPs and servlets:
 *
 * <pre>
 *     MfaResult r = Mfa.get().initiate("EFT", userId, MfaService.LOGIN, request.getRemoteAddr());
 * </pre>
 *
 * {@link #get()} builds the service on first use from mfa.properties, found at
 * <ol>
 *   <li>the file named by system property {@code -Dmfa.config=D:/mfa/mfa.properties}
 *       (or environment variable MFA_CONFIG), else</li>
 *   <li>{@code mfa.properties} on the class path (WEB-INF/classes).</li>
 * </ol>
 * The database comes from mfa.db.jndi or mfa.db.url. To use the app's own connection helper instead, call
 * {@code Mfa.init(() -> DBConnection.getConnection())} once at startup (listener or servlet init()).
 */
public final class Mfa {

    private static final Logger LOG = System.getLogger(Mfa.class.getName());

    public static final String CONFIG_PROPERTY = "mfa.config";
    public static final String CONFIG_ENV = "MFA_CONFIG";
    public static final String CONFIG_RESOURCE = "mfa.properties";

    /** Service and admin, built together from the same settings and connections. */
    private static final class Pair {
        final MfaService service;
        final MfaAdmin admin;

        Pair(MfaService service, MfaAdmin admin) {
            this.service = service;
            this.admin = admin;
        }
    }

    private static volatile Pair instance;

    private Mfa() {
    }

    /** The shared service, created from mfa.properties on first call. Throws IllegalStateException on bad config. */
    public static MfaService get() {
        return pair().service;
    }

    /** Admin operations (admin page) on the same database and settings as {@link #get()}. */
    public static MfaAdmin admin() {
        return pair().admin;
    }

    private static Pair pair() {
        Pair p = instance;
        if (p == null) {
            synchronized (Mfa.class) {
                if (instance == null) {
                    instance = create(loadProperties(), null);
                }
                p = instance;
            }
        }
        return p;
    }

    /** mfa.properties for settings, the app's own connections for the database. */
    public static MfaService init(ConnectionProvider db) {
        return init(loadProperties(), db);
    }

    /** Settings and database from the given properties (mfa.db.jndi or mfa.db.url). */
    public static MfaService init(Properties props) {
        return init(props, null);
    }

    /** Replaces the shared service. db may be null to use mfa.db.* from props. */
    public static synchronized MfaService init(Properties props, ConnectionProvider db) {
        instance = create(props, db);
        return instance.service;
    }

    /** Forgets the shared service; the next get() builds it again. */
    static synchronized void reset() {
        instance = null;
    }

    private static Pair create(Properties props, ConnectionProvider db) {
        MfaSettings settings = MfaSettings.fromProperties(props);
        ConnectionProvider provider = db != null ? db : providerFrom(settings);
        Pair p = new Pair(new MfaService(provider, settings), new MfaAdmin(provider, settings));
        LOG.log(Level.INFO, "MFA library ready: db=" + (db != null ? "host ConnectionProvider" : provider)
                + ", " + settings);
        return p;
    }

    private static ConnectionProvider providerFrom(MfaSettings s) {
        if (s.getDbJndi() != null) {
            return new JndiProvider(s.getDbJndi());
        }
        if (s.getDbUrl() != null) {
            return new DriverManagerProvider(s.getDbUrl(), s.getDbUser(), s.getDbPassword(), s.getDbDriver());
        }
        throw new IllegalStateException("No MFA database configured: set mfa.db.jndi or mfa.db.url in "
                + CONFIG_RESOURCE + ", or call Mfa.init(connectionProvider) at startup");
    }

    /** Reads mfa.properties from -Dmfa.config / MFA_CONFIG, else from the class path. */
    public static Properties loadProperties() {
        String external = System.getProperty(CONFIG_PROPERTY);
        if (external == null || external.isBlank()) {
            external = System.getenv(CONFIG_ENV);
        }
        Properties p = new Properties();
        if (external != null && !external.isBlank()) {
            Path file = Paths.get(external.trim());
            if (!Files.isRegularFile(file)) {
                throw new IllegalStateException("MFA config file not found: " + file.toAbsolutePath()
                        + " (from -D" + CONFIG_PROPERTY + " / " + CONFIG_ENV + ")");
            }
            try (InputStream in = Files.newInputStream(file)) {
                load(p, in);
            } catch (IOException e) {
                throw new IllegalStateException("Cannot read MFA config " + file.toAbsolutePath(), e);
            }
            return p;
        }
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        InputStream in = cl == null ? null : cl.getResourceAsStream(CONFIG_RESOURCE);
        if (in == null) {
            in = Mfa.class.getClassLoader().getResourceAsStream(CONFIG_RESOURCE);
        }
        if (in == null) {
            throw new IllegalStateException(CONFIG_RESOURCE + " not found: put it in WEB-INF/classes, or start with -D"
                    + CONFIG_PROPERTY + "=<path to mfa.properties>");
        }
        try (InputStream stream = in) {
            load(p, stream);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read " + CONFIG_RESOURCE + " from the class path", e);
        }
        return p;
    }

    private static void load(Properties p, InputStream in) throws IOException {
        try (Reader r = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            p.load(r);
        }
    }
}
