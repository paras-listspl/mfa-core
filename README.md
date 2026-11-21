# mfa-core: MFA as a drop-in jar

The same second-factor features as `mfa-service` (SMS_OTP, LEGACY_QR, NO_AUTH, audit), packaged as **one jar**
that a JSP/Servlet application calls directly. There is no MFA web service to deploy and no API key.

- Java 11+, plain JDBC, no Spring. Works on Tomcat 9 (javax) and Tomcat 10+ (jakarta).
- Self-contained: zxing is packed inside under its own package, and logging uses the JDK's own logger.
- Same tables, settings, result codes and behaviour as mfa-service.

## What goes into a consumer app's `WEB-INF/lib`

| Jar | When |
|---|---|
| `mfa-core-1.0.0.jar` | always |
| Oracle driver (`ojdbc8/11.jar`) | always. Most apps already have it (or it is in Tomcat's `lib`) |
| `QRValidationApp.jar` + `commons-codec-*.jar` | **not needed** when `mfa.qr.private-key(-file)` is set (see [LEGACY_QR](#legacy_qr-built-in-no-qrvalidationappjar)). Only for the reflection fallback. |

There is no pom and no Maven in the consumer app. Eclipse picks the jars up under **Web App Libraries**.

## Build the jar (once, on a developer machine)

```bash
cd mfa-core
mvn clean package          # -> target/mfa-core-1.0.0.jar (+ -sources.jar for Eclipse source lookup)
```

`target/original-mfa-core-1.0.0.jar` is the jar before zxing is packed in. Don't distribute that one.
Apps that do use Maven can run `mvn install` and add `com.list:mfa-core:1.0.0`. It brings no further dependencies.

## Integrate into a JSP app

### 1. Database (once, as the MFA schema owner)

```sql
@db/drop.sql        -- only when an older MFA schema exists (e.g. mfa-service's 6 tables): DATA IS LOST
@db/schema.sql
@db/seed.sql        -- auth types (required) + EFTUSER1-3 test users (delete them if not wanted)
GRANT SELECT, INSERT ON SMSBANK.SMSOUTQUEUE TO <the MFA DB user>;   -- as SMSBANK or a DBA
GRANT SELECT ON POLY.USERSMSTR TO <the MFA DB user>;                -- CBS user import / lookups
GRANT SELECT ON POLY.CUSTOMERMASTER TO <the MFA DB user>;
```

**5 tables:**

| Table | Holds |
|---|---|
| `MFA_USER` | One row per CBS user code (`USER_CODE` = `POLY.USERSMSTR.USM_CODE`), with mobile no, device id and status |
| `MFA_USER_APP_CONFIG` | Which factor (`SMS_OTP` / `LEGACY_QR` / `NO_AUTH`) a user gets per `APP_CODE` (`EFT`, `AML`, ...) and purpose. Off (`AUTH_ENABLED='N'`) or no row = not enrolled. |
| `MFA_AUTH_CONFIG` | OTP length, expiry, attempts and SMS text per auth type |
| `MFA_CHALLENGE` | Issued challenges (OTP hash only) |
| `MFA_AUDIT` | Every initiate, verify and admin change |

There is no app table: an app exists once users have config rows for its code.

**Users come from the source in each module's `mfa.user.import-sql`** (CBS for EFT, AML and CIBIL). Use
**Import users** on the admin page. For CBS you can instead run
[db/import-users-from-cbs.sql](db/import-users-from-cbs.sql). Both add every `POLY.USERSMSTR` user that has a mobile no
(`POLY.CUSTOMERMASTER.REG_MOBILENO` via `USM_CUSTCODE`) or a QR device id (`USM_DEVICEID`). Re-running takes the
mobile and device from CBS where CBS has them, keeps a value entered on the admin page where CBS is blank, and keeps
each user's status. The admin page can enrol the imported users for an app at the same
time: QR when a device id is known, otherwise SMS. Rows that already exist are never changed.

### Admin page

Copy [samples/jsp/mfaAdmin.jsp](samples/jsp/mfaAdmin.jsp) into one app's `jsplib/`. One page serves every app, because
all apps share the MFA database. It is installed in EFT_INDIRECT_UI as `jsplib/mfaAdmin.jsp`.

- **Login:** the fixed password is `mfa.admin.password`. Set it as `${MFA_ADMIN_PASSWORD}` on the server, or as
  `sha256:<hex>`; it must be at least 12 characters. Without it the page is disabled.
  Each wrong password is delayed by 2 seconds and audited. The session id changes on login.
- **Users:** search by user code. Per app, set the factor (SMS_OTP / LEGACY_QR / NO_AUTH / not enrolled), or
  activate / deactivate a user.
- **Mobile no / QR device id:** add or change them per user. A save is refused when `mfa.user.mobile-sql` /
  `mfa.user.device-sql` returns a value for that user, because that value is the one used at login: update it in the
  source system instead. Mobile numbers must be 10–15 digits, with an optional leading `+`; spaces and dashes are removed.
- **Add / update user:** also creates a user the import did not provide; enrol it for an app afterwards. Leave mobile
  no and device id blank to add a user with neither, e.g. for NO_AUTH.
- **Import users:** uses `mfa.user.import-sql`, with optional enrolment.
- **Safety:** all changes are POST, protected by a per-session CSRF token, with redirect-after-post. Every change writes
  an `MFA_AUDIT` row (`ADMIN_LOGIN`, `ADMIN_IMPORT`, `ADMIN_SET_AUTH`, `ADMIN_STATUS`, `ADMIN_ADD_USER`, `ADMIN_SET_CONTACT` with
  a masked number).
- The apps listed come from `mfa.admin.apps`, plus any code already in use.

**Which mobile number / device id is used.** The library checks two sources, in order:
1. **CBS, live.** With `mfa.user.mobile-sql` / `mfa.user.device-sql` set, the value is read from the CBS tables
   (for example `POLY`) at every initiate.
2. **`MFA_USER`.** When CBS has nothing for that user, `MFA_USER.MOBILE_NO` / `DEVICE_ID` is used: the value from the
   import, or one entered on the admin page.

`MFA_USER_APP_CONFIG` still decides which factor each user gets. The queries run on the MFA connection, so grant the
MFA user read access:
```sql
GRANT SELECT ON POLY.USERSMSTR TO MFA_APP;
GRANT SELECT ON POLY.CUSTOMERMASTER TO MFA_APP;
```
The first column of the first row is used. Only when both CBS and `MFA_USER` are blank does the login fail with
`MOBILE_NOT_REGISTERED` / `DEVICE_NOT_REGISTERED`.

### 2. `mfa.properties`

Copy [samples/mfa.properties](samples/mfa.properties) to the project's `src` folder, so it ends up in
`WEB-INF/classes`. To keep passwords out of the WAR, put it outside and start Tomcat with
`-Dmfa.config=D:/mfa/mfa.properties` (in `bin/setenv.bat`).

| Key | Required | Meaning |
|---|---|---|
| `mfa.db.jndi` **or** `mfa.db.url` + `mfa.db.user` + `mfa.db.password` | one of them (or option C below) | MFA schema connection |
| `mfa.sms.outward-no-sql` | yes | Next SOQ_OUTWARDNO |
| `mfa.sms.insert-sql` | yes | SMSOUTQUEUE insert. Bind order: 1 = outward no, 2 = mobile, 3 = text. **Match the real column list.** |
| `mfa.sms.retry-max` | no (5) | Retries on ORA-00001 |
| `mfa.user.mobile-sql` | no | Query for the user's mobile number, with one `?` for the user code, e.g. `SELECT REG_MOBILENO FROM POLY.CUSTOMERMASTER WHERE CUSTOMERID = (SELECT USM_CUSTCODE FROM POLY.USERSMSTR WHERE USM_CODE = ?)`. When set and CBS has a value, it wins over `MFA_USER.MOBILE_NO` (which is the fallback). |
| `mfa.user.device-sql` | no | Query for the QR device id, e.g. `SELECT USM_DEVICEID FROM POLY.USERSMSTR WHERE USM_CODE = ?`. When set and CBS has a value, it wins over `MFA_USER.DEVICE_ID` (which is the fallback). |
| `mfa.qr.private-key-file` **or** `mfa.qr.private-key` | for LEGACY_QR users | RSA private key for the built-in QR encryption (see below) |
| `mfa.qr.encryptor-class` / `-method` / `-jar` | no (`list.ValidationQRLogin` / `getValidation`) | Reflection fallback into QRValidationApp.jar, used only when no key is set |
| `mfa.qr.payload-format` | yes | `{otp} {deviceId} {externalUserId} {appCode} {purpose} {challengeId}`. **Must match the scanner app.** |
| `mfa.qr.size-px` | no (250) | QR image size. Use 400 with a 4096-bit key. |

Values may contain `${ENV_NAME}` or `${ENV_NAME:default}`, filled from `-D` system properties or environment variables.

OTP length, expiry, max attempts and the SMS text are not in this file. They stay in table `MFA_AUTH_CONFIG`.

**Database options:**
- **(A) JNDI:** `mfa.db.jndi=java:comp/env/jdbc/MFA`, with a pooled `<Resource>` in the app's `context.xml`.
- **(B) URL:** `mfa.db.url/user/password`. Opens a new connection per call (no pool), so only use it for low volume.
  Use `jdbc:oracle:thin:@HOST:1521:SID` for a SID (the form in the app's INI `DBAddress`) or
  `jdbc:oracle:thin:@//HOST:1521/SERVICE` for a service name. A bare `HOST:1521:SID` is accepted, and the
  mixed `@//HOST:1521:SID` (which fails with `UnknownHostException: //HOST`) is corrected with a WARNING.
  If the listener rejects the name in the configured form (ORA-12505 for a SID, ORA-12514 for a service), the
  same host, port and name are tried once in the other form; if that connects it is kept, with a WARNING naming
  the value to put in the file. Other errors (wrong password, host down) are never retried.
  On first use the log names the file it read (`config=...`) and reports `MFA database connection OK` or `FAILED`.
- **(C) Reuse the app's own connection helper** (recommended when the app has one). Leave `mfa.db.*` empty and
  call once at startup, e.g. in a servlet's `init()` or a `ServletContextListener`:
  ```java
  Mfa.init(() -> DBConnection.getConnection());   // must return a connection to the MFA schema
  ```
  The library closes every connection it takes, so pooled connections go back to the pool.

### LEGACY_QR: built in, no QRValidationApp.jar

`QRValidationApp.jar` does one thing: `Base64(RSA/ECB/PKCS1Padding encrypt-with-private-key(payload))`, using the
key in its own `QRlogin.properties` (`validationdata=...`). mfa-core does the same itself
(`qr/RsaQrPayloadEncryptor`). Its output was checked to be **byte-identical** to both jar versions:

| Jar | Key | QR content |
|---|---|---|
| `QRValidationApp.jar` (2021, also in mfa-service/lib) | RSA 2048 | 344 chars |
| `QRValidationApp_06022026.jar` (2024) | RSA 4096 | 684 chars (set `mfa.qr.size-px=400`) |

The code is the same in both jars; only the key differs. Use the key whose public half the scanner app holds.

Set it in one of two ways:
- `mfa.qr.private-key-file=D:/mfa/QRlogin.properties`. This can be the jar's own `QRlogin.properties`, extracted from the
  jar. A file holding the raw Base64 key or a PEM `PRIVATE KEY` block also works.
- `mfa.qr.private-key=${MFA_QR_PRIVATE_KEY}`, from an environment variable or `-D` property.

The key is a secret. Keep it outside the WAR and out of source control. The key is parsed at startup, so a
bad key stops `Mfa.get()` with a clear error instead of failing at the first QR login.

Improvements over the jar:
- The key is never printed. The jar prints its private key to stdout, so it lands in catalina.out, on every QR.
- A failure is reported as `QR_GENERATION_FAILED`. The jar returns `""` or `"ERROR"`, which would have been
  rendered as a QR code.
- A payload that is too long for the key gets a clear error.

Without a key setting, the library falls back to calling `list.ValidationQRLogin.getValidation` by reflection.
That needs `QRValidationApp.jar` and `commons-codec` in WEB-INF/lib.

### 3. Login flow

Copy and adapt [samples/jsp/mfa-start.jsp](samples/jsp/mfa-start.jsp) and [samples/jsp/mfa-otp.jsp](samples/jsp/mfa-otp.jsp).

```
login.jsp ──password OK──> session.mfaPendingUser = userId ──> mfa-start.jsp
mfa-start.jsp:  r = Mfa.get().initiate("EFT", userId, MfaService.LOGIN, request.getRemoteAddr())
    NOT_REQUIRED              -> log the user in (as before MFA)
    OTP_SENT / QR_GENERATED   -> session.mfaChallenge = r.getChallengeId() -> mfa-otp.jsp
    anything else             -> back to login.jsp with r.getMessage()
mfa-otp.jsp (POST):  v = Mfa.get().verify(challengeId, otp, request.getRemoteAddr())
    VERIFIED                  -> log the user in
    INVALID_OTP               -> show v.getAttemptsLeft(), let them retry
    LOCKED / EXPIRED / ...    -> back to login.jsp
```

Rules for the host app:
- Mark the user as logged in **only** after `NOT_REQUIRED` or `VERIFIED`. Every protected page must check that
  attribute and not `mfaPendingUser`.
- Keep `challengeId` in the session. Never take it from a request parameter.
- For transaction approval, make the same two calls with `MfaService.AUTHORIZE` before posting.
- A health page can call `Mfa.get().ping()`.

In a servlet, the same calls work: `import com.list.mfa.core.*;`.

## API

| Call | Returns |
|---|---|
| `Mfa.get()` | The shared `MfaService`, built on first use from `mfa.properties`. It throws `IllegalStateException` with a clear message if the config is wrong. |
| `Mfa.init(ConnectionProvider)` / `Mfa.init(Properties)` / `Mfa.init(Properties, ConnectionProvider)` | (Re)build the shared service, e.g. at startup so bad config fails early |
| `new MfaService(dataSource or () -> conn, MfaSettings)` | When the app manages the instance itself (thread-safe; create one) |
| `initiate(appCode, externalUserId, purpose, clientIp)` | `MfaResult` |
| `verify(challengeId, otp, clientIp)` | `MfaResult` |
| `ping()` | `true` when the MFA schema answers |

`initiate` and `verify` never throw. Every problem comes back as a FAILED result.
`MfaResult` has `getCode()` (a `ResultCode`), `isSuccess()`, `getStatus()` (`SUCCESS`/`FAILED`), `getMessage()`,
`getChallengeId()`, `getMaskedMobile()`, `getQrImage()` (a `data:image/png;base64,...` URI that goes straight into
`<img src>`), `getAttemptsLeft()`, and `getData()`. It is serializable, so it is safe to keep in the session.

## Result codes

| Code | Meaning |
|---|---|
| `OTP_SENT`, `QR_GENERATED` | Challenge created: show the OTP page |
| `NOT_REQUIRED` | User is configured for NO_AUTH: let them in |
| `VERIFIED` | OTP correct; challenge consumed |
| `USER_NOT_ENROLLED` | No enabled config row for app + user code + purpose (also an unknown app or user) |
| `USER_INACTIVE` | User deactivated on the admin page (MFA_USER.STATUS = 'I') |
| `AUTH_TYPE_DISABLED` | MFA_AUTH_CONFIG.ENABLED = 'N' |
| `AUTH_TYPE_NOT_SUPPORTED` | EMAIL_OTP / BIOMETRIC configured for user |
| `MOBILE_NOT_REGISTERED`, `DEVICE_NOT_REGISTERED` | Missing channel on MFA_USER |
| `SMS_SEND_FAILED`, `QR_GENERATION_FAILED` | Delivery problem (details in the log) |
| `CHALLENGE_NOT_FOUND`, `INVALID_OTP`, `EXPIRED`, `LOCKED`, `ALREADY_USED` | Verify outcomes |
| `BAD_REQUEST`, `INTERNAL_ERROR` | Bad input / unexpected error (details in the log) |

## How it behaves (same as mfa-service)

- **OTP storage:** only `SHA-256(challengeId:otp)` is stored. The plain OTP is never logged or audited.
- **SMS:** the challenge row and the SMSOUTQUEUE row are written in one transaction, so a failed SMS leaves no
  orphan challenge. A duplicate SOQ_OUTWARDNO (ORA-00001) is retried up to `mfa.sms.retry-max` times.
- **Verify:** the challenge row is locked (`SELECT ... FOR UPDATE`), so two parallel verifies cannot both succeed.
  Each challenge can be used once.
- **Audit:** every initiate and verify writes one MFA_AUDIT row after the business transaction has ended, so the row
  survives a rollback. An audit failure is logged and never breaks the login.
- **Connections:** connections are always closed. Connections handed out with auto-commit off are handled.
- **Logging:** `java.lang.System.Logger`, which on Tomcat ends up in the normal catalina/localhost log. To route it to
  Log4j2 instead, add `log4j-jpl` to WEB-INF/lib.
- **Purge:** run `db/purge.sql` daily (DB job or cron).

## Differences from mfa-service

- Called in-process, so there are no REST endpoints, no `X-API-KEY` and no `/health`. Use `ping()` instead.
- New `mfa.db.*` keys, plus `${VAR:default}` placeholders. The Spring `spring.datasource.*` and `server.*` keys are gone.
- LEGACY_QR encryption is built in (`mfa.qr.private-key(-file)`). QRValidationApp.jar and commons-codec are no longer needed.
- The `mfa.qr.encryptor-class` default is `list.ValidationQRLogin`, the real class in QRValidationApp.jar.
- The debug `System.out.println` of the QR OTP is removed.

## Project layout

```
pom.xml                         build only: release 11, zxing shaded to com.list.mfa.core.shaded.zxing
db/                             schema.sql, seed.sql, drop.sql, import-users-from-cbs.sql, purge.sql (also in the jar)
samples/mfa.properties          annotated config to copy into consumer apps
samples/jsp/                    mfa-start.jsp, mfa-otp.jsp, mfaAdmin.jsp (admin page)
src/main/java/com/list/mfa/core/
  Mfa                           static entry point for JSPs: get() / init(...)
  MfaService                    initiate, verify, ping
  MfaAdmin                      admin page operations: users, factor per app, status, user import
  MfaSettings                   mfa.* settings: fromProperties() or builder()
  MfaResult, ResultCode         what the host checks
  ConnectionProvider            () -> Connection, for the host's own connection helper
  MfaException                  internal control flow
  internal/                     MfaDao (all SQL), SmsSender, OtpUtil, Rows, JNDI / DriverManager providers
  qr/                           QrGenerator; RsaQrPayloadEncryptor (built-in), LegacyQrPayloadEncryptor (reflection fallback)
src/test/java/...               H2 (Oracle mode) tests: SMS, QR, NO_AUTH, lockout, expiry, rollback,
                                outward-no collision, validation, audit, config loading
```

## Tests

```bash
mvn test
```

The tests need no Oracle. They load `db/schema.sql` and `db/seed.sql` into H2 in Oracle mode, with a stub
`SMSBANK.SMSOUTQUEUE` table.
