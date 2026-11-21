package com.list.mfa.core.internal;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns the Oracle address forms people actually paste into mfa.db.url into a valid thin-driver URL.
 *
 * <ul>
 *   <li>{@code host:port:SID} (the app's INI DBAddress form) becomes {@code jdbc:oracle:thin:@host:port:SID}</li>
 *   <li>{@code host:port/SERVICE} or {@code //host:port/SERVICE} becomes {@code jdbc:oracle:thin:@//host:port/SERVICE}</li>
 *   <li>{@code jdbc:oracle:thin:@//host:port:SID}, which mixes both forms and makes the driver look up the host
 *       {@code //host} (UnknownHostException), becomes {@code jdbc:oracle:thin:@host:port:SID}</li>
 * </ul>
 * Every other URL (other databases, TNS descriptors, already valid forms) is returned unchanged.
 */
public final class OracleUrls {

    private static final String THIN = "jdbc:oracle:thin:@";

    /** [//]host:port(:|/)name, nothing else. */
    private static final Pattern ADDRESS =
            Pattern.compile("(//)?([A-Za-z0-9._-]+):(\\d{1,5})([:/])([A-Za-z0-9._$#-]+)");

    private OracleUrls() {
    }

    /** The corrected URL, or the input when it needs no change. */
    public static String normalize(String url) {
        if (url == null) {
            return null;
        }
        String u = url.trim();
        String lower = u.toLowerCase();
        String address;
        if (lower.startsWith(THIN)) {
            address = u.substring(THIN.length()).trim();
        } else if (!lower.startsWith("jdbc:")) {
            address = u;
        } else {
            return u;
        }
        Matcher m = ADDRESS.matcher(address);
        if (!m.matches()) {
            return u;
        }
        String host = m.group(2);
        String port = m.group(3);
        String name = m.group(5);
        return ":".equals(m.group(4))
                ? THIN + host + ":" + port + ":" + name
                : THIN + "//" + host + ":" + port + "/" + name;
    }

    /**
     * The same host, port and name in the other form: SID URL to service URL and back. Null when the URL is not a
     * plain Oracle thin {@code host:port:SID} / {@code //host:port/SERVICE} address.
     */
    public static String alternate(String url) {
        String n = normalize(url);
        if (n == null || !n.startsWith(THIN)) {
            return null;
        }
        Matcher m = ADDRESS.matcher(n.substring(THIN.length()));
        if (!m.matches()) {
            return null;
        }
        String host = m.group(2);
        String port = m.group(3);
        String name = m.group(5);
        return ":".equals(m.group(4))
                ? THIN + "//" + host + ":" + port + "/" + name
                : THIN + host + ":" + port + ":" + name;
    }

    /**
     * True for the errors that mean "this address form does not work here", so the other form is worth one try:
     * <ul>
     *   <li>ORA-12505 (listener does not know the SID) and ORA-12514 (does not know the service name);</li>
     *   <li>"NL Exception was generated": the driver could not parse the address at all, before any network
     *       traffic (seen with ojdbc6 on {@code @//host:port/service}).</li>
     * </ul>
     * Anything else (bad password, host down) is a real failure and must not trigger a retry in the other form.
     */
    public static boolean isUnknownName(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (t instanceof java.sql.SQLException) {
                int code = ((java.sql.SQLException) t).getErrorCode();
                if (code == 12505 || code == 12514) {
                    return true;
                }
            }
            String msg = t.getMessage();
            if (msg != null && (msg.contains("ORA-12505") || msg.contains("ORA-12514")
                    || msg.contains("NL Exception was generated"))) {
                return true;
            }
        }
        return false;
    }
}
