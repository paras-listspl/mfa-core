package com.list.mfa.core.qr;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Base64;
import java.util.Map;

/** Builds the plain payload from the configured format, encrypts it, renders a PNG data URI. */
public class QrGenerator {

    private static final int BLACK = 0xFF000000;
    private static final int WHITE = 0xFFFFFFFF;

    private final QrPayloadEncryptor encryptor;
    private final String payloadFormat;
    private final int sizePx;

    public QrGenerator(QrPayloadEncryptor encryptor, String payloadFormat, int sizePx) {
        this.encryptor = encryptor;
        this.payloadFormat = payloadFormat;
        this.sizePx = sizePx;
    }

    /** @param values placeholder values: otp, deviceId, externalUserId, appCode, purpose, challengeId */
    public String generateDataUri(Map<String, String> values) {
        String plain = payloadFormat;
        for (Map.Entry<String, String> e : values.entrySet()) {
            plain = plain.replace("{" + e.getKey() + "}", e.getValue() == null ? "" : e.getValue());
        }
        String encrypted = encryptor.encrypt(plain);
        return "data:image/png;base64," + Base64.getEncoder().encodeToString(render(encrypted));
    }

    /** QR matrix from zxing core, PNG from the JDK (no zxing-javase needed). */
    private byte[] render(String content) {
        try {
            BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx,
                    Map.of(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M,
                            EncodeHintType.CHARACTER_SET, "UTF-8",
                            EncodeHintType.MARGIN, 1));
            BufferedImage image = new BufferedImage(matrix.getWidth(), matrix.getHeight(),
                    BufferedImage.TYPE_BYTE_BINARY);
            for (int y = 0; y < matrix.getHeight(); y++) {
                for (int x = 0; x < matrix.getWidth(); x++) {
                    image.setRGB(x, y, matrix.get(x, y) ? BLACK : WHITE);
                }
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (!ImageIO.write(image, "PNG", out)) {
                throw new IllegalStateException("No PNG writer available");
            }
            return out.toByteArray();
        } catch (WriterException | IOException e) {
            throw new IllegalStateException("QR render failed", e);
        }
    }
}
