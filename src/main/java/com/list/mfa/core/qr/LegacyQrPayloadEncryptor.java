package com.list.mfa.core.qr;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;

/**
 * Fallback, used only when mfa.qr.private-key / private-key-file is not set: delegates to
 * ValidationQRLogin.getValidation(payload) from QRValidationApp.jar (which also needs commons-codec).
 * Prefer {@link RsaQrPayloadEncryptor}: same output, no extra jars, and the key is not printed to stdout.
 *
 * Equivalent to:
 * <pre>
 *     return ValidationQRLogin.getValidation(payload);
 * </pre>
 * The call is made by class name (resolved once, on first use) so that
 *  - the project compiles without the jar in a Maven repo, and
 *  - it works even if ValidationQRLogin sits in the default package (which cannot be imported).
 *
 * Lookup order: the application's own classpath (WEB-INF/lib in the WAR), then the jar file
 * named by mfa.qr.encryptor-jar if it exists (used when running from Eclipse).
 */
public class LegacyQrPayloadEncryptor implements QrPayloadEncryptor {

    private final String className;
    private final String methodName;
    private final String fallbackJar;
    private volatile Method method;

    public LegacyQrPayloadEncryptor(String className, String methodName, String fallbackJar) {
        this.className = className;
        this.methodName = methodName;
        this.fallbackJar = fallbackJar;
    }

    @Override
    public String encrypt(String payload) {
        try {
            Object out = resolve().invoke(null, payload);
            // QRValidationApp swallows its own errors and returns "" (key/properties problem) or "ERROR".
            if (out == null || out.toString().isEmpty() || "ERROR".equals(out.toString())) {
                throw new IllegalStateException(className + "." + methodName + " failed (returned "
                        + (out == null ? "null" : "'" + out + "'") + "); see its stack trace in the console log");
            }
            return out.toString();
        } catch (InvocationTargetException e) {
            throw new IllegalStateException("QR payload encryption failed", e.getCause());
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("Cannot access " + className + "." + methodName, e);
        }
    }

    private Method resolve() {
        Method m = method;
        if (m == null) {
            synchronized (this) {
                if (method == null) {
                    try {
                        Method found = loadClass().getMethod(methodName, String.class);
                        if (!Modifier.isStatic(found.getModifiers())) {
                            throw new IllegalStateException(className + "." + methodName + " is not static");
                        }
                        method = found;
                    } catch (ClassNotFoundException | NoSuchMethodException e) {
                        throw new IllegalStateException("QRValidationApp.jar not found or "
                                + className + "." + methodName + "(String) missing", e);
                    }
                }
                m = method;
            }
        }
        return m;
    }

    private Class<?> loadClass() throws ClassNotFoundException {
        ClassLoader own = LegacyQrPayloadEncryptor.class.getClassLoader();
        try {
            return Class.forName(className, true, own);
        } catch (ClassNotFoundException e) {
            File jar = fallbackJar == null || fallbackJar.isBlank() ? null : new File(fallbackJar);
            if (jar == null || !jar.isFile()) {
                throw e;
            }
            try {
                // Kept open for the life of the app on purpose: the loaded class stays in use.
                URLClassLoader loader = new URLClassLoader(new URL[]{jar.toURI().toURL()}, own);
                return Class.forName(className, true, loader);
            } catch (MalformedURLException bad) {
                throw new ClassNotFoundException("Bad jar path " + fallbackJar, bad);
            }
        }
    }
}
