package com.list.mfa.core.qr;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class RsaQrPayloadEncryptorTest {

    static KeyPair keys;
    static String privateB64;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        keys = g.generateKeyPair();
        privateB64 = Base64.getEncoder().encodeToString(keys.getPrivate().getEncoded());
    }

    /** What the scanner app does: Base64-decode, RSA-decrypt with the public key. */
    public static String scannerDecrypt(String encrypted, KeyPair kp) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.DECRYPT_MODE, kp.getPublic());
        return new String(c.doFinal(Base64.getDecoder().decode(encrypted)), StandardCharsets.UTF_8);
    }

    @Test
    void publicKeyRecoversPayload() throws Exception {
        String payload = "482913|DEVICE-001|EFTUSER2|EFT";
        String enc = new RsaQrPayloadEncryptor(privateB64).encrypt(payload);
        assertEquals(payload, scannerDecrypt(enc, keys));
        assertEquals(344, enc.length(), "2048-bit -> 256 bytes -> 344 Base64 chars, no line breaks");
    }

    @Test
    void outputIsDeterministicLikeTheLegacyJar() {
        RsaQrPayloadEncryptor e = new RsaQrPayloadEncryptor(privateB64);
        assertEquals(e.encrypt("123456|D"), e.encrypt("123456|D"));
    }

    @Test
    void keyFileFormatsAllWork(@TempDir Path dir) throws Exception {
        String expected = new RsaQrPayloadEncryptor(privateB64).encrypt("x");

        Path raw = Files.writeString(dir.resolve("key.b64"), privateB64 + "\n");
        Path pem = Files.writeString(dir.resolve("key.pem"), "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(keys.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
        Path legacy = Files.writeString(dir.resolve("QRlogin.properties"), "validationdata=" + privateB64 + "\n");

        for (Path f : new Path[]{raw, pem, legacy}) {
            assertEquals(expected, RsaQrPayloadEncryptor.fromFile(f).encrypt("x"), f.getFileName().toString());
        }
    }

    @Test
    void badKeyFailsFast(@TempDir Path dir) {
        assertThrows(IllegalStateException.class, () -> new RsaQrPayloadEncryptor(""));
        assertThrows(IllegalStateException.class, () -> new RsaQrPayloadEncryptor("not base64 !!"));
        assertThrows(IllegalStateException.class, () -> new RsaQrPayloadEncryptor("QUJDRA=="));
        assertThrows(IllegalStateException.class, () -> RsaQrPayloadEncryptor.fromFile(dir.resolve("missing.pem")));
    }

    @Test
    void tooLongPayloadIsExplained() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new RsaQrPayloadEncryptor(privateB64).encrypt("9".repeat(246)));
        assertTrue(e.getMessage().contains("at most 245"), e.getMessage());
    }
}
