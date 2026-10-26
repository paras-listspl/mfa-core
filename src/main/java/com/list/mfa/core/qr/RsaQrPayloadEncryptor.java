package com.list.mfa.core.qr;

import javax.crypto.Cipher;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Properties;

/**
 * The LEGACY_QR scheme built in: same output as QRValidationApp.jar's ValidationQRLogin.getValidation(payload),
 * without that jar or commons-codec.
 *
 * <pre>
 *     Base64( RSA/ECB/PKCS1Padding encrypt-with-PRIVATE-key( payload ) )
 * </pre>
 * The scanner app decrypts with the matching public key. PKCS#1 v1.5 private-key padding is deterministic, so
 * the result is byte-identical to the legacy jar for the same key and payload.
 *
 * <p>Differences from the legacy jar: the key comes from configuration (not a properties file inside a jar), it
 * is parsed once at startup (a bad key fails fast), it is never printed, and a failure throws instead of
 * returning "" / "ERROR" (which would have been rendered as a QR code).
 */
public class RsaQrPayloadEncryptor implements QrPayloadEncryptor {

    /** Same transformation as Cipher.getInstance("RSA") on the SunJCE provider, spelled out. */
    private static final String TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    /** The property name QRValidationApp.jar reads from QRlogin.properties. */
    private static final String LEGACY_KEY_PROPERTY = "validationdata";

    private final RSAPrivateKey key;
    private final int maxPayloadBytes;

    /** @param base64Pkcs8Key Base64 PKCS#8 private key (the validationdata value), or a PEM "PRIVATE KEY" block */
    public RsaQrPayloadEncryptor(String base64Pkcs8Key) {
        this.key = parse(base64Pkcs8Key);
        // PKCS#1 v1.5 padding needs 11 bytes of the modulus.
        this.maxPayloadBytes = (key.getModulus().bitLength() + 7) / 8 - 11;
    }

    /**
     * Key from a file: raw Base64, a PEM block, or QRValidationApp's own QRlogin.properties
     * ({@code validationdata=...}).
     */
    public static RsaQrPayloadEncryptor fromFile(Path file) {
        String text;
        try {
            text = Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read QR private key file " + file.toAbsolutePath(), e);
        }
        if (text.contains(LEGACY_KEY_PROPERTY)) {
            Properties p = new Properties();
            try {
                p.load(new StringReader(text));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            text = p.getProperty(LEGACY_KEY_PROPERTY, "");
        }
        return new RsaQrPayloadEncryptor(text);
    }

    @Override
    public String encrypt(String payload) {
        byte[] plain = payload.getBytes(StandardCharsets.UTF_8);
        if (plain.length > maxPayloadBytes) {
            throw new IllegalStateException("QR payload is " + plain.length + " bytes; this "
                    + key.getModulus().bitLength() + "-bit key allows at most " + maxPayloadBytes
                    + ". Shorten mfa.qr.payload-format.");
        }
        try {
            // Cipher is not thread-safe; a new one per call is cheap next to the RSA operation itself.
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key);
            return Base64.getEncoder().encodeToString(cipher.doFinal(plain));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("QR payload encryption failed", e);
        }
    }

    public int getKeyBits() {
        return key.getModulus().bitLength();
    }

    private static RSAPrivateKey parse(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalStateException("QR private key is empty");
        }
        String b64 = text.replaceAll("-----(BEGIN|END) [A-Z ]+-----", "").replaceAll("\\s", "");
        try {
            byte[] der = Base64.getDecoder().decode(b64);
            return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (IllegalArgumentException | GeneralSecurityException | ClassCastException e) {
            throw new IllegalStateException("QR private key is not a Base64 PKCS#8 RSA private key", e);
        }
    }
}
