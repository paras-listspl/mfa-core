package com.list.mfa.core.qr;

/** Encrypts the plain QR payload before it is rendered. One implementation per QR scheme. */
public interface QrPayloadEncryptor {

    String encrypt(String payload);
}
