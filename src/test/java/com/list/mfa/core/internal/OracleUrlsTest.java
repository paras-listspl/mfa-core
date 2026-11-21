package com.list.mfa.core.internal;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class OracleUrlsTest {

    @Test
    void mixedServiceAndSidFormBecomesSid() {
        // The live failure: UnknownHostException "//172.21.80.121".
        assertEquals("jdbc:oracle:thin:@172.21.80.121:1521:vitthal",
                OracleUrls.normalize("jdbc:oracle:thin:@//172.21.80.121:1521:vitthal"));
    }

    @Test
    void bareIniAddressBecomesSidUrl() {
        assertEquals("jdbc:oracle:thin:@172.21.80.121:1521:vitthal",
                OracleUrls.normalize(" 172.21.80.121:1521:vitthal "));
    }

    @Test
    void bareServiceAddressBecomesServiceUrl() {
        assertEquals("jdbc:oracle:thin:@//dbhost.local:1521/newtest", OracleUrls.normalize("dbhost.local:1521/newtest"));
        assertEquals("jdbc:oracle:thin:@//dbhost:1521/newtest", OracleUrls.normalize("//dbhost:1521/newtest"));
    }

    @Test
    void validUrlsAreUnchanged() {
        String sid = "jdbc:oracle:thin:@172.21.80.121:1521:vitthal";
        String service = "jdbc:oracle:thin:@//172.100.30.18:1521/newtest";
        String tns = "jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=h)(PORT=1521))(CONNECT_DATA=(SID=x)))";
        String h2 = "jdbc:h2:mem:mfa;MODE=Oracle";
        assertEquals(sid, OracleUrls.normalize(sid));
        assertEquals(service, OracleUrls.normalize(service));
        assertEquals(tns, OracleUrls.normalize(tns));
        assertEquals(h2, OracleUrls.normalize(h2));
        assertNull(OracleUrls.normalize(null));
    }

    @Test
    void thinPrefixIsCaseInsensitive() {
        assertEquals("jdbc:oracle:thin:@h:1521:X", OracleUrls.normalize("JDBC:ORACLE:THIN:@//h:1521:X"));
    }
}
