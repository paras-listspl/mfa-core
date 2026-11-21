package com.list.mfa.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MfaSettingsTest {

    @AfterEach
    void clear() {
        System.clearProperty("MFA_TEST_SECRET");
    }

    private static Properties minimal() {
        Properties p = new Properties();
        p.setProperty("mfa.sms.outward-no-sql", TestDb.OUTWARD_NO_SQL);
        p.setProperty("mfa.sms.insert-sql", TestDb.INSERT_SQL);
        p.setProperty("mfa.qr.payload-format", "{otp}|{deviceId}");
        return p;
    }

    @Test
    void defaults() {
        MfaSettings s = MfaSettings.fromProperties(minimal());
        assertEquals(5, s.getSmsRetryMax());
        assertEquals("list.ValidationQRLogin", s.getQrEncryptorClass());
        assertEquals("getValidation", s.getQrEncryptorMethod());
        assertEquals(250, s.getQrSizePx());
        assertNull(s.getQrEncryptorJar());
        assertNull(s.getDbUrl());
        assertNull(s.getDbJndi());
    }

    @Test
    void dbUrlMistakesAreCorrected() {
        Properties p = minimal();
        p.setProperty("mfa.db.url", "jdbc:oracle:thin:@//172.21.80.121:1521:vitthal");
        assertEquals("jdbc:oracle:thin:@172.21.80.121:1521:vitthal", MfaSettings.fromProperties(p).getDbUrl());
        p.setProperty("mfa.db.url", "172.21.80.121:1521:vitthal");
        assertEquals("jdbc:oracle:thin:@172.21.80.121:1521:vitthal", MfaSettings.fromProperties(p).getDbUrl());
    }

    @Test
    void dbUrlThatIsNotJdbcIsRejected() {
        Properties p = minimal();
        p.setProperty("mfa.db.url", "172.21.80.121 vitthal");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
        assertTrue(e.getMessage().contains("must be a JDBC URL"), e.getMessage());
    }

    @Test
    void allKeysAreRead() {
        Properties p = minimal();
        p.setProperty("mfa.db.jndi", " java:comp/env/jdbc/MFA ");
        p.setProperty("mfa.db.url", "jdbc:oracle:thin:@//h:1521/s");
        p.setProperty("mfa.db.user", "MFA_APP");
        p.setProperty("mfa.db.password", "pw");
        p.setProperty("mfa.sms.retry-max", "7");
        p.setProperty("mfa.qr.encryptor-class", "list.ValidationQRLogin");
        p.setProperty("mfa.qr.encryptor-method", "enc");
        p.setProperty("mfa.qr.encryptor-jar", "D:/mfa/QRValidationApp.jar");
        p.setProperty("mfa.qr.size-px", "300");

        MfaSettings s = MfaSettings.fromProperties(p);

        assertEquals("java:comp/env/jdbc/MFA", s.getDbJndi());
        assertEquals("jdbc:oracle:thin:@//h:1521/s", s.getDbUrl());
        assertEquals("MFA_APP", s.getDbUser());
        assertEquals("pw", s.getDbPassword());
        assertEquals(7, s.getSmsRetryMax());
        assertEquals("list.ValidationQRLogin", s.getQrEncryptorClass());
        assertEquals("enc", s.getQrEncryptorMethod());
        assertEquals("D:/mfa/QRValidationApp.jar", s.getQrEncryptorJar());
        assertEquals(300, s.getQrSizePx());
        assertTrue(!s.toString().contains("pw"), "password must not be printed");
    }

    @Test
    void missingRequiredKeyFailsFast() {
        for (String key : new String[]{"mfa.sms.outward-no-sql", "mfa.sms.insert-sql", "mfa.qr.payload-format"}) {
            Properties p = minimal();
            p.setProperty(key, "  ");
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
            assertTrue(e.getMessage().contains(key), e.getMessage());
        }
    }

    @Test
    void qrKeyIsReadButNeverPrinted() {
        Properties p = minimal();
        p.setProperty("mfa.qr.private-key", "MIIEvgSECRETKEYMATERIAL");
        MfaSettings s = MfaSettings.fromProperties(p);
        assertEquals("MIIEvgSECRETKEYMATERIAL", s.getQrPrivateKey());
        assertTrue(!s.toString().contains("SECRET"), s.toString());

        p.setProperty("mfa.qr.private-key-file", "D:/mfa/qr-key.pem");
        assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
    }

    @Test
    void adminKeysAreReadAndValidated() {
        Properties p = minimal();
        p.setProperty("mfa.admin.password", "a-long-admin-password");
        p.setProperty("mfa.admin.apps", " eft, AML ,eft,, ");
        p.setProperty("mfa.user.import-sql", "SELECT USM_CODE, NULL, USM_DEVICEID FROM POLY.USERSMSTR");
        MfaSettings s = MfaSettings.fromProperties(p);
        assertEquals("a-long-admin-password", s.getAdminPassword());
        assertEquals(java.util.List.of("EFT", "AML"), s.getAdminApps());
        assertTrue(s.getUserImportSql().startsWith("SELECT USM_CODE"));
        assertTrue(!s.toString().contains("a-long-admin-password"), s.toString());

        p.setProperty("mfa.user.import-sql", "SELECT USM_CODE, NULL, NULL FROM POLY.USERSMSTR WHERE USM_CODE = ?");
        assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
    }

    @Test
    void badNumberFailsFast() {
        Properties p = minimal();
        p.setProperty("mfa.qr.size-px", "big");
        assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
    }

    @Test
    void placeholdersResolveFromSystemPropertiesWithDefaults() {
        System.setProperty("MFA_TEST_SECRET", "s3cret");
        Properties p = minimal();
        p.setProperty("mfa.db.password", "${MFA_TEST_SECRET}");
        p.setProperty("mfa.db.user", "${MFA_TEST_UNSET_USER:MFA_APP}");
        MfaSettings s = MfaSettings.fromProperties(p);
        assertEquals("s3cret", s.getDbPassword());
        assertEquals("MFA_APP", s.getDbUser());

        p.setProperty("mfa.db.password", "${MFA_TEST_UNSET_SECRET}");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> MfaSettings.fromProperties(p));
        assertTrue(e.getMessage().contains("MFA_TEST_UNSET_SECRET"), e.getMessage());
    }
}
