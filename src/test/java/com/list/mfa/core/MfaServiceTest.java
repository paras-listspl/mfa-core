package com.list.mfa.core;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.list.mfa.core.qr.RsaQrPayloadEncryptorTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MfaServiceTest {

    private static final String IP = "10.1.2.3";

    private TestDb db;
    private MfaService mfa;
    /** Plain QR payloads seen by the fake encryptor. */
    private final List<String> qrPayloads = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        db = new TestDb();
        mfa = service(TestDb.settings().build());
    }

    @AfterEach
    void tearDown() throws Exception {
        db.close();
    }

    private MfaService service(MfaSettings settings) {
        return new MfaService(db.ds, settings);
    }

    private MfaService serviceWithFakeQr(MfaSettings settings) {
        return new MfaService(db.ds::getConnection, settings, payload -> {
            qrPayloads.add(payload);
            return "ENC:" + payload;
        });
    }

    private String lastSmsText() throws SQLException {
        return (String) db.query("SELECT SOQ_MESSAGE FROM SMSBANK.SMSOUTQUEUE ORDER BY SOQ_OUTWARDNO DESC");
    }

    private String challengeStatus(String id) throws SQLException {
        return (String) db.query("SELECT STATUS FROM MFA_CHALLENGE WHERE CHALLENGE_ID = ?", id);
    }

    private static String otherOtp(String otp) {
        char first = otp.charAt(0) == '9' ? '0' : (char) (otp.charAt(0) + 1);
        return first + otp.substring(1);
    }

    // ================================================================ SMS_OTP

    @Test
    void smsInitiateThenVerify() throws Exception {
        MfaResult r = mfa.initiate("EFT", "EFTUSER1", "login", IP);

        assertEquals(ResultCode.OTP_SENT, r.getCode());
        assertTrue(r.isSuccess());
        assertEquals("SUCCESS", r.getStatus());
        assertEquals("XXXXXX9999", r.getMaskedMobile());
        assertEquals("SMS_OTP", r.getAuthType());
        assertEquals(180L, r.get("expirySeconds"));
        String id = r.getChallengeId();
        assertNotNull(id);

        String sms = lastSmsText();
        assertTrue(sms.contains("for EFT login"), sms);
        assertTrue(sms.contains("Valid for 3 min"), sms);
        assertEquals("9999999999", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));
        String otp = sms.substring(0, 6);

        // Only the hash is stored.
        String hash = (String) db.query("SELECT OTP_HASH FROM MFA_CHALLENGE WHERE CHALLENGE_ID = ?", id);
        assertEquals(64, hash.length());
        assertFalse(hash.contains(otp));

        MfaResult v = mfa.verify(id, otp, IP);
        assertEquals(ResultCode.VERIFIED, v.getCode());
        assertEquals("EFTUSER1", v.get("externalUserId"));
        assertEquals("LOGIN", v.get("purpose"));
        assertEquals("VERIFIED", challengeStatus(id));

        // Single use.
        assertEquals(ResultCode.ALREADY_USED, mfa.verify(id, otp, IP).getCode());
    }

    @Test
    void wrongOtpCountsDownThenLocks() throws Exception {
        String id = mfa.initiate("EFT", "EFTUSER1", MfaService.LOGIN, IP).getChallengeId();
        String otp = lastSmsText().substring(0, 6);
        String wrong = otherOtp(otp);

        MfaResult first = mfa.verify(id, wrong, IP);
        assertEquals(ResultCode.INVALID_OTP, first.getCode());
        assertEquals(2, first.getAttemptsLeft());
        assertEquals(1, mfa.verify(id, wrong, IP).getAttemptsLeft());
        assertEquals(ResultCode.LOCKED, mfa.verify(id, wrong, IP).getCode());

        // Even the right OTP is refused now.
        assertEquals(ResultCode.LOCKED, mfa.verify(id, otp, IP).getCode());
        assertEquals("LOCKED", challengeStatus(id));
    }

    @Test
    void expiredChallengeIsRefused() throws Exception {
        String id = mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getChallengeId();
        String otp = lastSmsText().substring(0, 6);
        db.update("UPDATE MFA_CHALLENGE SET EXPIRES_ON = ? WHERE CHALLENGE_ID = ?",
                Timestamp.from(Instant.now().minusSeconds(1)), id);

        assertEquals(ResultCode.EXPIRED, mfa.verify(id, otp, IP).getCode());
        assertEquals("EXPIRED", challengeStatus(id));
    }

    @Test
    void smsFailureRollsBackChallenge() throws Exception {
        MfaService broken = service(TestDb.settings()
                .smsInsertSql("INSERT INTO SMSBANK.NO_SUCH_TABLE (A, B, C) VALUES (?, ?, ?)").build());

        MfaResult r = broken.initiate("EFT", "EFTUSER1", "LOGIN", IP);

        assertEquals(ResultCode.SMS_SEND_FAILED, r.getCode());
        assertEquals("FAILED", r.getStatus());
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_CHALLENGE"));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE RESULT_CODE = 'SMS_SEND_FAILED'"));
    }

    @Test
    void outwardNumberCollisionIsRetried() throws Exception {
        db.update("CREATE SEQUENCE SOQ_TEST_SEQ START WITH 1");
        db.update("INSERT INTO SMSBANK.SMSOUTQUEUE (SOQ_OUTWARDNO, SOQ_MESSAGE) VALUES (1, 'taken')");
        MfaService m = service(TestDb.settings().smsOutwardNoSql("SELECT SOQ_TEST_SEQ.NEXTVAL FROM DUAL").build());

        assertEquals(ResultCode.OTP_SENT, m.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(1, db.count("SELECT COUNT(*) FROM SMSBANK.SMSOUTQUEUE WHERE SOQ_OUTWARDNO = 2"));
    }

    @Test
    void outwardNumberCollisionGivesUpAfterRetryMax() throws Exception {
        db.update("INSERT INTO SMSBANK.SMSOUTQUEUE (SOQ_OUTWARDNO, SOQ_MESSAGE) VALUES (1, 'taken')");
        MfaService m = service(TestDb.settings().smsOutwardNoSql("SELECT 1 FROM DUAL").smsRetryMax(3).build());

        assertEquals(ResultCode.SMS_SEND_FAILED, m.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_CHALLENGE"));
    }

    @Test
    void missingMobileIsReported() throws Exception {
        db.update("UPDATE MFA_USER SET MOBILE_NO = NULL WHERE USER_ID = 1");
        assertEquals(ResultCode.MOBILE_NOT_REGISTERED, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
    }

    // ================================================================ contact lookup from CBS (POLY)

    private static final String MOBILE_SQL = "SELECT REG_MOBILENO FROM POLY.CUSTOMERMASTER WHERE CUSTOMERID = "
            + "(SELECT USM_CUSTCODE FROM POLY.USERSMSTR WHERE USM_CODE = ?)";
    private static final String DEVICE_SQL = "SELECT USM_DEVICEID FROM POLY.USERSMSTR WHERE USM_CODE = ?";

    private void createPoly() throws SQLException {
        db.createPoly();
    }

    @Test
    void mobileComesFromCbsWhenConfigured() throws Exception {
        createPoly();
        MfaService m = service(TestDb.settings().userMobileSql(MOBILE_SQL).build());

        MfaResult r = m.initiate("EFT", "EFTUSER1", "LOGIN", IP);

        assertEquals(ResultCode.OTP_SENT, r.getCode());
        assertEquals("XXXXXX2345", r.getMaskedMobile());
        assertEquals("9822012345", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));
        assertEquals(ResultCode.VERIFIED, m.verify(r.getChallengeId(), lastSmsText().substring(0, 6), IP).getCode());
    }

    @Test
    void noCbsMobileFallsBackToMfaUser() throws Exception {
        createPoly();
        db.update("DELETE FROM POLY.CUSTOMERMASTER");   // MFA_USER 1 still has 9999999999
        MfaService m = service(TestDb.settings().userMobileSql(MOBILE_SQL).build());

        MfaResult r = m.initiate("EFT", "EFTUSER1", "LOGIN", IP);
        assertEquals(ResultCode.OTP_SENT, r.getCode());
        assertEquals("9999999999", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));

        // Neither CBS nor MFA_USER has one
        db.update("UPDATE MFA_USER SET MOBILE_NO = NULL WHERE USER_ID = 1");
        assertEquals(ResultCode.MOBILE_NOT_REGISTERED, m.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
    }

    @Test
    void deviceComesFromCbsWhenConfigured() throws Exception {
        createPoly();
        MfaService m = serviceWithFakeQr(TestDb.settings().userDeviceSql(DEVICE_SQL).build());

        assertEquals(ResultCode.QR_GENERATED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
        assertTrue(qrPayloads.get(0).matches("\\d{6}\\|CBS-DEVICE-77\\|EFTUSER2\\|EFT"), qrPayloads.get(0));

        // CBS blank -> the device stored on MFA_USER (DEVICE-001)
        db.update("UPDATE POLY.USERSMSTR SET USM_DEVICEID = '  ' WHERE USM_CODE = 'EFTUSER2'");
        assertEquals(ResultCode.QR_GENERATED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
        assertTrue(qrPayloads.get(1).matches("\\d{6}\\|DEVICE-001\\|EFTUSER2\\|EFT"), qrPayloads.get(1));

        db.update("UPDATE MFA_USER SET DEVICE_ID = NULL WHERE USER_ID = 2");
        assertEquals(ResultCode.DEVICE_NOT_REGISTERED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
    }

    @Test
    void brokenLookupFallsBackToMfaUser() throws Exception {
        // POLY tables do not exist here -> MFA_USER values are used
        MfaService m = serviceWithFakeQr(TestDb.settings().userMobileSql(MOBILE_SQL).userDeviceSql(DEVICE_SQL).build());

        assertEquals(ResultCode.OTP_SENT, m.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals("9999999999", db.query("SELECT SOQ_MOBILENO FROM SMSBANK.SMSOUTQUEUE"));

        assertEquals(ResultCode.QR_GENERATED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
        assertTrue(qrPayloads.get(0).matches("\\d{6}\\|DEVICE-001\\|EFTUSER2\\|EFT"), qrPayloads.get(0));

        // Broken lookup and nothing stored
        db.update("UPDATE MFA_USER SET DEVICE_ID = NULL WHERE USER_ID = 2");
        assertEquals(ResultCode.DEVICE_NOT_REGISTERED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
    }

    @Test
    void lookupSqlMustHaveOneParameter() {
        assertThrows(IllegalStateException.class, () -> TestDb.settings()
                .userDeviceSql("SELECT USM_DEVICEID FROM POLY.USERSMSTR WHERE USM_CODE = 'LIST'").build());
    }

    // ================================================================ LEGACY_QR

    @Test
    void qrInitiateRendersPngThenVerifies() throws Exception {
        MfaService m = serviceWithFakeQr(TestDb.settings().build());

        MfaResult r = m.initiate("EFT", "EFTUSER2", "LOGIN", IP);

        assertEquals(ResultCode.QR_GENERATED, r.getCode());
        String payload = qrPayloads.get(0);
        assertTrue(payload.matches("\\d{6}\\|DEVICE-001\\|EFTUSER2\\|EFT"), payload);

        String uri = r.getQrImage();
        assertTrue(uri.startsWith("data:image/png;base64,"));
        BufferedImage img = ImageIO.read(new ByteArrayInputStream(
                Base64.getDecoder().decode(uri.substring("data:image/png;base64,".length()))));
        assertEquals(250, img.getWidth());
        assertEquals(250, img.getHeight());

        String otp = payload.substring(0, 6);
        assertEquals(ResultCode.VERIFIED, m.verify(r.getChallengeId(), otp, IP).getCode());
    }

    @Test
    void builtInRsaQrCanBeScannedAndDecrypted() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        MfaService m = service(TestDb.settings()
                .qrPrivateKey(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded())).build());

        MfaResult r = m.initiate("EFT", "EFTUSER2", "LOGIN", IP);
        assertEquals(ResultCode.QR_GENERATED, r.getCode());

        // Act as the scanner app: read the QR image, then decrypt with the public key.
        BufferedImage img = ImageIO.read(new ByteArrayInputStream(
                Base64.getDecoder().decode(r.getQrImage().substring("data:image/png;base64,".length()))));
        int[] pixels = img.getRGB(0, 0, img.getWidth(), img.getHeight(), null, 0, img.getWidth());
        // PURE_BARCODE: read the generated image exactly (camera-style detection is not what is under test)
        String scanned = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(
                        new RGBLuminanceSource(img.getWidth(), img.getHeight(), pixels))),
                Map.of(DecodeHintType.PURE_BARCODE, Boolean.TRUE)).getText();
        String payload = RsaQrPayloadEncryptorTest.scannerDecrypt(scanned, kp);
        assertTrue(payload.matches("\\d{6}\\|DEVICE-001\\|EFTUSER2\\|EFT"), payload);

        assertEquals(ResultCode.VERIFIED, m.verify(r.getChallengeId(), payload.substring(0, 6), IP).getCode());
    }

    @Test
    void badQrKeyFailsAtStartup() {
        assertThrows(IllegalStateException.class,
                () -> service(TestDb.settings().qrPrivateKey("bm90IGEga2V5").build()));
    }

    @Test
    void qrEncryptorFailureIsReported() throws Exception {
        MfaService m = new MfaService(db.ds::getConnection, TestDb.settings().build(), payload -> {
            throw new IllegalStateException("boom");
        });
        assertEquals(ResultCode.QR_GENERATION_FAILED, m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_CHALLENGE"));
    }

    @Test
    void missingQrJarIsReportedNotThrown() {
        // Default LegacyQrPayloadEncryptor; ValidationQRLogin is not on the test class path.
        assertEquals(ResultCode.QR_GENERATION_FAILED, mfa.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
    }

    @Test
    void missingDeviceIsReported() throws Exception {
        db.update("UPDATE MFA_USER SET DEVICE_ID = NULL WHERE USER_ID = 2");
        assertEquals(ResultCode.DEVICE_NOT_REGISTERED, mfa.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
    }

    // ================================================================ NO_AUTH and lookups

    @Test
    void noAuthUserIsLetThrough() throws Exception {
        MfaResult r = mfa.initiate("EFT", "EFTUSER3", "LOGIN", IP);
        assertEquals(ResultCode.NOT_REQUIRED, r.getCode());
        assertTrue(r.isSuccess());
        assertNull(r.getChallengeId());
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_CHALLENGE"));
    }

    @Test
    void lookupFailures() throws Exception {
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("NOPE", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "NOBODY", "LOGIN", IP).getCode());
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "EFTUSER1", "AUTHORIZE", IP).getCode());

        db.update("UPDATE MFA_USER SET STATUS = 'I' WHERE USER_ID = 1");
        assertEquals(ResultCode.USER_INACTIVE, mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());

        db.update("UPDATE MFA_AUTH_CONFIG SET ENABLED = 'N' WHERE AUTH_TYPE = 'LEGACY_QR'");
        assertEquals(ResultCode.AUTH_TYPE_DISABLED, mfa.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());

        db.update("UPDATE MFA_AUTH_CONFIG SET ENABLED = 'Y' WHERE AUTH_TYPE = 'EMAIL_OTP'");
        db.update("UPDATE MFA_USER_APP_CONFIG SET AUTH_TYPE = 'EMAIL_OTP' WHERE UAC_ID = 3");
        assertEquals(ResultCode.AUTH_TYPE_NOT_SUPPORTED, mfa.initiate("EFT", "EFTUSER3", "LOGIN", IP).getCode());

        db.update("UPDATE MFA_USER_APP_CONFIG SET AUTH_ENABLED = 'N' WHERE UAC_ID = 2");
        assertEquals(ResultCode.USER_NOT_ENROLLED, mfa.initiate("EFT", "EFTUSER2", "LOGIN", IP).getCode());
    }

    // ================================================================ validation

    @Test
    void badInputIsRejected() {
        assertEquals(ResultCode.BAD_REQUEST, mfa.initiate(null, "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(ResultCode.BAD_REQUEST, mfa.initiate("EF T", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(ResultCode.BAD_REQUEST, mfa.initiate("EFT", " ", "LOGIN", IP).getCode());
        assertEquals(ResultCode.BAD_REQUEST, mfa.initiate("EFT", "x".repeat(51), "LOGIN", IP).getCode());
        MfaResult badPurpose = mfa.initiate("EFT", "EFTUSER1", "PAY", IP);
        assertEquals(ResultCode.BAD_REQUEST, badPurpose.getCode());
        assertTrue(badPurpose.getMessage().startsWith("purpose must be one of"));

        assertEquals(ResultCode.BAD_REQUEST, mfa.verify("not-a-uuid", "123456", IP).getCode());
        assertEquals(ResultCode.BAD_REQUEST, mfa.verify(UUID.randomUUID().toString(), "12", IP).getCode());
        assertEquals(ResultCode.BAD_REQUEST, mfa.verify(UUID.randomUUID().toString(), "12ab56", IP).getCode());
        assertEquals(ResultCode.CHALLENGE_NOT_FOUND,
                mfa.verify(UUID.randomUUID().toString(), "123456", IP).getCode());
    }

    // ================================================================ audit / connections

    @Test
    void everyCallIsAudited() throws Exception {
        MfaResult r = mfa.initiate("EFT", "EFTUSER1", "LOGIN", IP);
        String otp = lastSmsText().substring(0, 6);
        mfa.verify(r.getChallengeId(), otp, IP);
        mfa.verify("garbage", "1", IP);

        assertEquals(3, db.count("SELECT COUNT(*) FROM MFA_AUDIT"));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'INITIATE' AND RESULT_CODE = 'OTP_SENT' "
                + "AND CHALLENGE_ID = ? AND CLIENT_IP = ? AND EXTERNAL_USER_ID = 'EFTUSER1'", r.getChallengeId(), IP));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE EVENT = 'VERIFY' AND RESULT_CODE = 'VERIFIED' "
                + "AND APP_CODE = 'EFT' AND AUTH_TYPE = 'SMS_OTP'"));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE RESULT_CODE = 'BAD_REQUEST' "
                + "AND CHALLENGE_ID IS NULL"));
        assertEquals(0, db.count("SELECT COUNT(*) FROM MFA_AUDIT WHERE DETAILS LIKE ?", "%" + otp + "%"));
    }

    @Test
    void hostConnectionWithAutoCommitOffStillCommits() throws Exception {
        MfaService m = new MfaService(() -> {
            Connection c = db.ds.getConnection();
            c.setAutoCommit(false);
            return c;
        }, TestDb.settings().build(), payload -> payload);

        String id = m.initiate("EFT", "EFTUSER2", "LOGIN", IP).getChallengeId();

        assertEquals("PENDING", challengeStatus(id));
        assertEquals(1, db.count("SELECT COUNT(*) FROM MFA_AUDIT"));
    }

    @Test
    void databaseDownGivesInternalErrorNotException() {
        MfaService down = new MfaService(() -> {
            throw new SQLException("ORA-12541: TNS:no listener");
        }, TestDb.settings().build());

        assertEquals(ResultCode.INTERNAL_ERROR, down.initiate("EFT", "EFTUSER1", "LOGIN", IP).getCode());
        assertEquals(ResultCode.INTERNAL_ERROR, down.verify(UUID.randomUUID().toString(), "123456", IP).getCode());
        assertFalse(down.ping());
        assertTrue(mfa.ping());
    }

    @Test
    void maskKeepsLastFourDigits() {
        assertEquals("XXXXXX1234", MfaService.mask("9876541234"));
        assertEquals("XXXX", MfaService.mask("123"));
        assertEquals("XXXX", MfaService.mask(null));
    }
}
