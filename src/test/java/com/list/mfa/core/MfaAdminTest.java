package com.list.mfa.core;

import com.list.mfa.core.MfaAdmin.ImportResult;
import com.list.mfa.core.MfaAdmin.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MfaAdminTest {

    private static final String IP = "10.9.9.9";
    private static final String PASSWORD = "admin-pass-1234";

    private TestDb db;
    private MfaAdmin admin;
    private MfaService mfa;

    @BeforeEach
    void setUp() throws Exception {
        db = new TestDb();
        db.createPoly();
        MfaSettings s = TestDb.settings().adminPassword(PASSWORD).adminApps("aml, EFT")
                .userImportSql(TestDb.IMPORT_SQL).build();
        admin = new MfaAdmin(db.ds::getConnection, s);
        mfa = new MfaService(db.ds::getConnection, s, payload -> payload);
    }

    @AfterEach
    void tearDown() throws Exception {
        db.close();
    }

    private String status(String userCode) throws Exception {
        return (String) db.query("SELECT STATUS FROM MFA_USER WHERE USER_CODE = ?", userCode);
    }

    // ================================================================ password

    @Test
    void plainPasswordIsCheckedAndAudited() throws Exception {
        assertTrue(admin.isEnabled());
        assertTrue(admin.checkPassword(PASSWORD, IP));
        assertFalse(admin.checkPassword("admin-pass-1235", IP));
        assertFalse(admin.checkPassword(null, IP));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_LOGIN' AND RESULT_CODE = 'OK'"));
        assertEquals(2, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_LOGIN' AND RESULT_CODE = 'FAILED' "
                + "AND CLIENT_IP = ?", IP));
    }

    @Test
    void sha256PasswordWorks() throws Exception {
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(PASSWORD.getBytes(StandardCharsets.UTF_8))) {
            hex.append(String.format("%02x", b));
        }
        MfaAdmin a = new MfaAdmin(db.ds::getConnection,
                TestDb.settings().adminPassword("sha256:" + hex.toString().toUpperCase()).build());
        assertTrue(a.checkPassword(PASSWORD, IP));
    }

    @Test
    void noPasswordMeansDisabled() {
        MfaAdmin a = new MfaAdmin(db.ds::getConnection, TestDb.settings().build());
        assertFalse(a.isEnabled());
        assertFalse(a.checkPassword("", IP));
    }

    @Test
    void weakOrMalformedPasswordFailsAtStartup() {
        assertThrows(IllegalStateException.class, () -> TestDb.settings().adminPassword("short").build());
        assertThrows(IllegalStateException.class, () -> TestDb.settings().adminPassword("sha256:abc").build());
    }

    // ================================================================ import

    @Test
    void importInsertsUpdatesSkipsAndKeepsStatus() throws Exception {
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('NEWUSER', 'C003', NULL)");
        db.update("INSERT INTO POLY.CUSTOMERMASTER VALUES ('C003', ' 9000000003 ', NULL)");
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('DUP', NULL, 'D-1')");
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('DUP', NULL, 'D-2')");

        ImportResult r = admin.importFromCbs(null, null, IP);

        // EFTUSER1, EFTUSER2, NEWUSER, DUP, DUP (NOMOB has neither, filtered by the query)
        assertEquals(5, r.getRead());
        assertEquals(2, r.getInserted());
        assertEquals(2, r.getUpdated());
        assertEquals(1, r.getSkipped());
        assertEquals("9822012345", db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'EFTUSER1'"));
        assertEquals("CBS-DEVICE-77", db.query("SELECT DEVICE_ID FROM MFA_USER WHERE USER_CODE = 'EFTUSER2'"));
        assertEquals("9000000003", db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'NEWUSER'"));
        assertEquals("A", status("NEWUSER"));
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_USER WHERE USER_CODE = 'NOMOB'"));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_USER_APP_CONFIG c JOIN MFA_USER u ON u.USER_ID = c.USER_ID "
                + "WHERE u.USER_CODE = 'EFTUSER1'"), "existing config untouched");

        admin.setStatus("EFTUSER1", false, IP);
        ImportResult again = admin.importFromCbs(null, null, IP);
        assertEquals(0, again.getInserted());
        assertEquals(0, again.getUpdated());
        assertEquals(4, again.getUnchanged());
        assertEquals("I", status("EFTUSER1"), "import keeps the admin's status");
        assertEquals(2, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_IMPORT'"));
    }

    @Test
    void importCanEnrolQrOrSmsWithoutTouchingExistingRows() throws Exception {
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('NEWUSER', 'C003', NULL)");
        db.update("INSERT INTO POLY.CUSTOMERMASTER VALUES ('C003', '9000000003', NULL)");

        assertEquals(3, admin.importFromCbs("aml", "", IP).getEnrolled());
        assertEquals(0, admin.importFromCbs("AML", "LOGIN", IP).getEnrolled(), "second run adds nothing");
        assertEquals(1, admin.importFromCbs("EFT", "LOGIN", IP).getEnrolled(), "only NEWUSER lacks an EFT row");

        User u2 = admin.listUsers("EFTUSER2", 10).get(0);
        assertEquals("LEGACY_QR", u2.authFor("AML", "LOGIN"));
        assertEquals("LEGACY_QR", u2.authFor("EFT", "LOGIN"));
        User nu = admin.listUsers("NEWUSER", 10).get(0);
        assertEquals("SMS_OTP", nu.authFor("AML", "LOGIN"));
        assertEquals("SMS_OTP", nu.authFor("EFT", "LOGIN"));
        assertNull(nu.authFor("AML", "AUTHORIZE"));

        // An imported, enrolled user can log in straight away.
        MfaResult r = mfa.initiate("AML", "NEWUSER", "LOGIN", IP);
        assertEquals(ResultCode.OTP_SENT, r.getCode());
        assertEquals("9000000003", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));
    }

    @Test
    void importCanEnrolWithAGivenAuthType() throws Exception {
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('NEWUSER', 'C003', NULL)");
        db.update("INSERT INTO POLY.CUSTOMERMASTER VALUES ('C003', '9000000003', NULL)");

        assertEquals(3, admin.importFromCbs("AML", "LOGIN", "no_auth", IP).getEnrolled());
        assertEquals("NO_AUTH", admin.listUsers("EFTUSER2", 10).get(0).authFor("AML", "LOGIN"), "even with a device");
        assertEquals(ResultCode.NOT_REQUIRED, mfa.initiate("AML", "NEWUSER", "LOGIN", IP).getCode());
        assertEquals("SMS_OTP", admin.listUsers("EFTUSER1", 10).get(0).authFor("EFT", "LOGIN"),
                "other apps untouched");
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_IMPORT' "
                + "AND DETAILS LIKE '%as NO_AUTH'"));

        assertThrows(IllegalArgumentException.class, () -> admin.importFromCbs("AML", "LOGIN", "EMAIL_OTP", IP));
    }

    @Test
    void bulkSetAuthCoversMatchingUsers() throws Exception {
        assertEquals(3, admin.setAuthForAll("", "eft", "login", "NO_AUTH", IP));
        for (User u : admin.listUsers("", 50)) {
            assertEquals("NO_AUTH", u.authFor("EFT", "LOGIN"), u.getUserCode());
        }
        assertEquals(ResultCode.NOT_REQUIRED, mfa.initiate("EFT", "EFTUSER3", "LOGIN", IP).getCode());

        assertEquals(1, admin.setAuthForAll("user2", "EFT", "LOGIN", "LEGACY_QR", IP));
        assertEquals("LEGACY_QR", admin.listUsers("EFTUSER2", 10).get(0).authFor("EFT", "LOGIN"));
        assertEquals("NO_AUTH", admin.listUsers("EFTUSER1", 10).get(0).authFor("EFT", "LOGIN"));

        assertEquals(3, admin.setAuthForAll(null, "EFT", "LOGIN", null, IP));
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());

        assertEquals(3, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_BULK_AUTH'"));
        assertThrows(IllegalArgumentException.class, () -> admin.setAuthForAll("", "EFT", "LOGIN", "BIOMETRIC", IP));
    }

    @Test
    void importNeedsTheQuery() {
        MfaAdmin a = new MfaAdmin(db.ds::getConnection, TestDb.settings().adminPassword(PASSWORD).build());
        assertFalse(a.isImportAvailable());
        assertThrows(IllegalStateException.class, () -> a.importFromCbs(null, null, IP));
    }

    // ================================================================ set auth / status

    @Test
    void setAuthAndStatusDriveTheLogin() throws Exception {
        admin.setAuth("EFTUSER1", "eft", "login", "NO_AUTH", IP);
        assertEquals(ResultCode.NOT_REQUIRED, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());

        admin.setAuth("EFTUSER1", "EFT", "LOGIN", null, IP);
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals("NO_AUTH", db.query("SELECT AUTH_TYPE FROM MFA_USER_APP_CONFIG WHERE UAC_ID = 1"),
                "disabling keeps the auth type");

        admin.setAuth("EFTUSER1", "EFT", "LOGIN", "SMS_OTP", IP);
        assertEquals(ResultCode.OTP_SENT, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());

        admin.setStatus("EFTUSER1", false, IP);
        assertEquals(ResultCode.USER_INACTIVE, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        admin.setStatus("EFTUSER1", true, IP);
        assertEquals(ResultCode.OTP_SENT, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());

        // A new app for an existing user
        admin.setAuth("EFTUSER3", "AML", "AUTHORIZE", "SMS_OTP", IP);
        assertEquals(ResultCode.MOBILE_NOT_REGISTERED, mfa.initiate("AML", "EFTUSER3", "AUTHORIZE", IP).getCode());

        assertEquals(4, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_SET_AUTH' AND CLIENT_IP = ?", IP));
        assertEquals(2, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_STATUS'"));
    }

    @Test
    void badInputIsRejectedWithAReadableMessage() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> admin.setAuth("NOBODY", "EFT", "LOGIN", "SMS_OTP", IP));
        assertTrue(e.getMessage().contains("NOBODY"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> admin.setAuth("EFTUSER1", "EFT", "LOGIN", "EMAIL_OTP", IP));
        assertThrows(IllegalArgumentException.class, () -> admin.setAuth("EFTUSER1", "E F T", "LOGIN", "SMS_OTP", IP));
        assertThrows(IllegalArgumentException.class, () -> admin.setAuth("EFTUSER1", "EFT", "PAY", "SMS_OTP", IP));
        assertThrows(IllegalArgumentException.class, () -> admin.setStatus(" ", true, IP));
    }

    // ================================================================ mobile / device entered by the admin

    @Test
    void adminMobileIsUsedWhenCbsHasNoneAndSurvivesReimport() throws Exception {
        // QRONLY: in CBS with a device id but no mobile no
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('QRONLY', NULL, 'DEV-9')");
        admin.importFromCbs(null, null, IP);
        assertNull(db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'QRONLY'"));

        admin.setMobile("QRONLY", " 98220-55555 ", IP);
        admin.setAuth("QRONLY", "EFT", "LOGIN", "SMS_OTP", IP);
        MfaService live = new MfaService(db.ds::getConnection, TestDb.settings().userMobileSql(
                "SELECT REG_MOBILENO FROM POLY.CUSTOMERMASTER WHERE CUSTOMERID = "
                        + "(SELECT USM_CUSTCODE FROM POLY.USERSMSTR WHERE USM_CODE = ?)").build());
        assertEquals(ResultCode.OTP_SENT, live.initiate("EFT", "QRONLY", "LOGIN", IP).getCode());
        assertEquals("9822055555", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));

        // A re-import (CBS still has no mobile for QRONLY) keeps the admin's number
        admin.importFromCbs(null, null, IP);
        assertEquals("9822055555", db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'QRONLY'"));
        assertEquals("DEV-9", db.query("SELECT DEVICE_ID FROM MFA_USER WHERE USER_CODE = 'QRONLY'"));

        // ...but once CBS has a number, CBS wins
        db.update("UPDATE POLY.USERSMSTR SET USM_CUSTCODE = 'C001' WHERE USM_CODE = 'QRONLY'");
        admin.importFromCbs(null, null, IP);
        assertEquals("9822012345", db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'QRONLY'"));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_SET_CONTACT' "
                + "AND DETAILS LIKE '%XXXXXX5555%'"));
    }

    @Test
    void adminCanAddAUserCbsDidNotHave() throws Exception {
        admin.setMobile("NOMOB", "+919822077777", IP);
        admin.setDevice("NOMOB", "DEV-NEW", IP);
        admin.setAuth("NOMOB", "AML", "LOGIN", "LEGACY_QR", IP);

        User u = admin.listUsers("NOMOB", 5).get(0);
        assertTrue(u.isActive());
        assertEquals("DEV-NEW", u.getDeviceId());
        assertEquals("LEGACY_QR", u.authFor("AML", "LOGIN"));
        assertEquals(ResultCode.QR_GENERATED, mfa.initiate("AML", "NOMOB", "LOGIN", IP).getCode());
        assertTrue(db.query("SELECT DETAILS FROM MFA_AUDIT WHERE EVENT = 'ADMIN_SET_CONTACT' ORDER BY AUDIT_ID")
                .toString().startsWith("user added"));
    }

    @Test
    void adminEditIsRefusedWhenTheSourceHasAValue() throws Exception {
        db.update("INSERT INTO POLY.USERSMSTR VALUES ('QRONLY', NULL, 'DEV-9')");
        MfaAdmin live = new MfaAdmin(db.ds::getConnection, TestDb.settings()
                .userMobileSql("SELECT REG_MOBILENO FROM POLY.CUSTOMERMASTER WHERE CUSTOMERID = "
                        + "(SELECT USM_CUSTCODE FROM POLY.USERSMSTR WHERE USM_CODE = ?)")
                .userDeviceSql("SELECT USM_DEVICEID FROM POLY.USERSMSTR WHERE USM_CODE = ?").build());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> live.setDevice("EFTUSER2", "DEV-NEW", IP));
        assertTrue(e.getMessage().contains("Device id for EFTUSER2"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> live.setMobile("EFTUSER1", "9000000001", IP));
        assertEquals("DEVICE-001", db.query("SELECT DEVICE_ID FROM MFA_USER WHERE USER_CODE = 'EFTUSER2'"));
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_SET_CONTACT'"));

        // Blank in the source: the admin's value is the one used at login, so it is saved
        live.setMobile("QRONLY", "9822055555", IP);
        assertEquals("9822055555", db.query("SELECT MOBILE_NO FROM MFA_USER WHERE USER_CODE = 'QRONLY'"));
    }

    @Test
    void adminEditIsSavedWhenTheLookupFails() throws Exception {
        MfaAdmin broken = new MfaAdmin(db.ds::getConnection, TestDb.settings()
                .userDeviceSql("SELECT X FROM POLY.NO_SUCH_TABLE WHERE USM_CODE = ?").build());

        broken.setDevice("EFTUSER2", "DEV-NEW", IP);
        assertEquals("DEV-NEW", db.query("SELECT DEVICE_ID FROM MFA_USER WHERE USER_CODE = 'EFTUSER2'"));
    }

    @Test
    void adminCanAddAUserWithNeitherValueForNoAuth() throws Exception {
        admin.addUser("NOCONTACT", IP);
        assertTrue(admin.listUsers("NOCONTACT", 5).get(0).isActive());
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "NOCONTACT", "LOGIN", IP).getCode());

        admin.setAuth("NOCONTACT", "EFT", "LOGIN", "NO_AUTH", IP);
        assertEquals(ResultCode.NOT_REQUIRED, mfa.initiate("EFT", "NOCONTACT", "LOGIN", IP).getCode());
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'ADMIN_ADD_USER' AND CLIENT_IP = ?", IP));

        assertThrows(IllegalArgumentException.class, () -> admin.addUser("NOCONTACT", IP));
        assertThrows(IllegalArgumentException.class, () -> admin.addUser("  ", IP));
    }

    @Test
    void badMobileOrDeviceIsRejected() {
        for (String bad : new String[]{"", "12345", "98220abcde", "+12", "1234567890123456"}) {
            assertThrows(IllegalArgumentException.class, () -> admin.setMobile("EFTUSER1", bad, IP), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> admin.setDevice("EFTUSER1", "  ", IP));
        assertThrows(IllegalArgumentException.class, () -> admin.setDevice("EFTUSER1", "dev<script>", IP));
    }

    // ================================================================ read

    @Test
    void listUsersAndAppCodes() {
        List<User> users = admin.listUsers("eftuser", 50);
        assertEquals(3, users.size());
        assertEquals("EFTUSER1", users.get(0).getUserCode());
        assertEquals("XXXXXX9999", users.get(0).getMaskedMobile());
        assertEquals("SMS_OTP", users.get(0).authFor("EFT", "LOGIN"));
        assertEquals("LEGACY_QR", users.get(1).authFor("EFT", "LOGIN"));
        assertEquals("DEVICE-001", users.get(1).getDeviceId());
        assertTrue(users.get(2).isActive());
        assertEquals(1, admin.listUsers("", 1).size());
        assertEquals(3, admin.countUsers());
        assertEquals(List.of("AML", "EFT"), admin.appCodes());
    }
}
