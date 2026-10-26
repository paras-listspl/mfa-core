package com.list.mfa.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The static holder used by JSPs. src/test/resources/mfa.properties points at an H2 database. */
class MfaTest {

    @AfterEach
    void reset() {
        System.clearProperty(Mfa.CONFIG_PROPERTY);
        Mfa.reset();
    }

    @Test
    void getLoadsMfaPropertiesFromClassPathOnce() {
        MfaService first = Mfa.get();
        assertTrue(first.ping());
        assertSame(first, Mfa.get());
    }

    @Test
    void externalConfigFileWins(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("mfa.properties");
        Files.writeString(file, "mfa.db.url=jdbc:h2:mem:mfa-external;MODE=Oracle;DB_CLOSE_DELAY=-1\n"
                + "mfa.db.user=sa\n"
                + "mfa.sms.outward-no-sql=SELECT 1 FROM DUAL\n"
                + "mfa.sms.insert-sql=INSERT INTO X VALUES (?, ?, ?)\n"
                + "mfa.qr.payload-format={otp}\n"
                + "mfa.qr.size-px=321\n", StandardCharsets.UTF_8);
        System.setProperty(Mfa.CONFIG_PROPERTY, file.toString());

        assertEquals("321", Mfa.loadProperties().getProperty("mfa.qr.size-px"));
        assertTrue(Mfa.get().ping());
    }

    @Test
    void missingExternalFileIsReported() {
        System.setProperty(Mfa.CONFIG_PROPERTY, "D:/definitely/not/here/mfa.properties");
        IllegalStateException e = assertThrows(IllegalStateException.class, Mfa::get);
        assertTrue(e.getMessage().contains("not found"), e.getMessage());
    }

    @Test
    void hostConnectionProviderIsUsed() throws Exception {
        try (TestDb db = new TestDb()) {
            MfaService s = Mfa.init(db.ds::getConnection);
            assertSame(s, Mfa.get());
            assertEquals(ResultCode.NOT_REQUIRED, Mfa.get().initiate("EFT", "EFTUSER3", "LOGIN", null).getCode());
        }
    }

    @Test
    void noDatabaseConfiguredFailsFast() {
        Properties p = new Properties();
        p.setProperty("mfa.sms.outward-no-sql", "SELECT 1 FROM DUAL");
        p.setProperty("mfa.sms.insert-sql", "INSERT INTO X VALUES (?, ?, ?)");
        p.setProperty("mfa.qr.payload-format", "{otp}");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> Mfa.init(p));
        assertTrue(e.getMessage().contains("mfa.db.jndi or mfa.db.url"), e.getMessage());
    }
}
