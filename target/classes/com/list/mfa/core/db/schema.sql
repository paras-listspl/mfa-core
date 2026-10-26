-- =====================================================================
-- MFA - schema (Oracle), used by mfa-core. Run as the MFA schema owner.
-- 5 tables. Users are keyed by their CBS user code (POLY.USERSMSTR.USM_CODE);
-- an app (EFT, AML, ...) is just the APP_CODE on its config rows.
-- Timestamps are set by the library (no DEFAULT SYSTIMESTAMP), so values are explicit in audit.
-- To rebuild an older schema (with MFA_CONSUMER_APP): run drop.sql first.
-- =====================================================================

CREATE SEQUENCE MFA_USER_SEQ START WITH 1 INCREMENT BY 1 NOCACHE;
CREATE SEQUENCE MFA_UAC_SEQ START WITH 1 INCREMENT BY 1 NOCACHE;
CREATE SEQUENCE MFA_AUDIT_SEQ START WITH 1 INCREMENT BY 1 CACHE 50;

-- A person known to MFA: one row per CBS user code. Filled by the CBS import (admin page / import-users-from-cbs.sql).
CREATE TABLE MFA_USER (
    USER_ID         NUMBER(12)      NOT NULL,
    USER_CODE       VARCHAR2(50)    NOT NULL,                -- CBS POLY.USERSMSTR.USM_CODE = the login user code
    MOBILE_NO       VARCHAR2(15),                            -- POLY.CUSTOMERMASTER.REG_MOBILENO (via USM_CUSTCODE)
    EMAIL           VARCHAR2(150),
    DEVICE_ID       VARCHAR2(100),                           -- POLY.USERSMSTR.USM_DEVICEID (QR scanner app device)
    STATUS          CHAR(1)         DEFAULT 'A' NOT NULL,    -- A = active, I = inactive (set on the admin page)
    CREATED_ON      TIMESTAMP       NOT NULL,
    UPDATED_ON      TIMESTAMP,
    CONSTRAINT PK_MFA_USER PRIMARY KEY (USER_ID),
    CONSTRAINT UK_MFA_USER_CODE UNIQUE (USER_CODE),
    CONSTRAINT CK_MFA_USER_STATUS CHECK (STATUS IN ('A','I'))
);

-- Global settings per auth type
CREATE TABLE MFA_AUTH_CONFIG (
    AUTH_TYPE       VARCHAR2(20)    NOT NULL,                -- NO_AUTH, SMS_OTP, EMAIL_OTP, LEGACY_QR, BIOMETRIC
    OTP_LENGTH      NUMBER(2)       DEFAULT 6 NOT NULL,
    EXPIRY_SECONDS  NUMBER(5)       DEFAULT 180 NOT NULL,
    MAX_ATTEMPTS    NUMBER(2)       DEFAULT 3 NOT NULL,
    MSG_TEMPLATE    VARCHAR2(500),                           -- SMS text; {otp} {expiryMin} {appCode} {purpose}
    ENABLED         CHAR(1)         DEFAULT 'Y' NOT NULL,    -- service-wide kill switch per type
    CONSTRAINT PK_MFA_AUTH_CONFIG PRIMARY KEY (AUTH_TYPE),
    CONSTRAINT CK_MFA_AC_ENABLED CHECK (ENABLED IN ('Y','N'))
);

-- Which auth type a user gets, per app, per purpose. One row per (user, app, purpose);
-- AUTH_ENABLED = 'N' means not enrolled (login fails with USER_NOT_ENROLLED).
CREATE TABLE MFA_USER_APP_CONFIG (
    UAC_ID              NUMBER(12)      NOT NULL,
    USER_ID             NUMBER(12)      NOT NULL,
    APP_CODE            VARCHAR2(30)    NOT NULL,            -- EFT, AML, ... (MFA_APP_CODE in the app's mfaInitiate.jsp)
    PURPOSE             VARCHAR2(20)    NOT NULL,            -- LOGIN, AUTHORIZE
    AUTH_TYPE           VARCHAR2(20)    NOT NULL,
    AUTH_ENABLED        CHAR(1)         DEFAULT 'Y' NOT NULL,
    CREATED_ON          TIMESTAMP       NOT NULL,
    UPDATED_ON          TIMESTAMP,
    CONSTRAINT PK_MFA_USER_APP_CONFIG PRIMARY KEY (UAC_ID),
    CONSTRAINT FK_MFA_UAC_USER FOREIGN KEY (USER_ID) REFERENCES MFA_USER (USER_ID),
    CONSTRAINT FK_MFA_UAC_AUTH FOREIGN KEY (AUTH_TYPE) REFERENCES MFA_AUTH_CONFIG (AUTH_TYPE),
    CONSTRAINT UK_MFA_UAC UNIQUE (USER_ID, APP_CODE, PURPOSE),
    CONSTRAINT CK_MFA_UAC_PURPOSE CHECK (PURPOSE IN ('LOGIN','AUTHORIZE')),
    CONSTRAINT CK_MFA_UAC_ENABLED CHECK (AUTH_ENABLED IN ('Y','N'))
);
CREATE INDEX IX_MFA_UAC_APP ON MFA_USER_APP_CONFIG (APP_CODE, PURPOSE);

-- One row per issued challenge. Purged after 30 days (see purge.sql).
CREATE TABLE MFA_CHALLENGE (
    CHALLENGE_ID        VARCHAR2(36)    NOT NULL,            -- UUID
    UAC_ID              NUMBER(12)      NOT NULL,
    APP_CODE            VARCHAR2(30)    NOT NULL,
    EXTERNAL_USER_ID    VARCHAR2(50)    NOT NULL,            -- the user code (copied for audit / verify result)
    PURPOSE             VARCHAR2(20)    NOT NULL,
    AUTH_TYPE           VARCHAR2(20)    NOT NULL,
    OTP_HASH            VARCHAR2(64)    NOT NULL,            -- SHA-256 hex of (challengeId:otp)
    STATUS              VARCHAR2(10)    NOT NULL,            -- PENDING, VERIFIED, EXPIRED, LOCKED
    ATTEMPTS            NUMBER(2)       DEFAULT 0 NOT NULL,
    MAX_ATTEMPTS        NUMBER(2)       NOT NULL,
    CREATED_ON          TIMESTAMP       NOT NULL,
    EXPIRES_ON          TIMESTAMP       NOT NULL,
    VERIFIED_ON         TIMESTAMP,
    CONSTRAINT PK_MFA_CHALLENGE PRIMARY KEY (CHALLENGE_ID),
    CONSTRAINT FK_MFA_CH_UAC FOREIGN KEY (UAC_ID) REFERENCES MFA_USER_APP_CONFIG (UAC_ID),
    CONSTRAINT CK_MFA_CH_STATUS CHECK (STATUS IN ('PENDING','VERIFIED','EXPIRED','LOCKED'))
);
CREATE INDEX IX_MFA_CH_CREATED ON MFA_CHALLENGE (CREATED_ON);

-- Every initiate / verify outcome and every admin change. Never purged. No FKs so it survives challenge purges.
CREATE TABLE MFA_AUDIT (
    AUDIT_ID            NUMBER(15)      NOT NULL,
    CHALLENGE_ID        VARCHAR2(36),
    APP_CODE            VARCHAR2(30),
    EXTERNAL_USER_ID    VARCHAR2(50),
    PURPOSE             VARCHAR2(20),
    AUTH_TYPE           VARCHAR2(20),
    EVENT               VARCHAR2(20)    NOT NULL,            -- INITIATE, VERIFY, ADMIN_LOGIN, ADMIN_IMPORT, ADMIN_SET_AUTH, ADMIN_STATUS
    RESULT_CODE         VARCHAR2(30)    NOT NULL,
    CLIENT_IP           VARCHAR2(45),
    DETAILS             VARCHAR2(500),
    CREATED_ON          TIMESTAMP       NOT NULL,
    CONSTRAINT PK_MFA_AUDIT PRIMARY KEY (AUDIT_ID)
);
CREATE INDEX IX_MFA_AUDIT_USER ON MFA_AUDIT (APP_CODE, EXTERNAL_USER_ID, CREATED_ON);
