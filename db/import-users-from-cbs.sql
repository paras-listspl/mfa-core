-- =====================================================================
-- MFA - import / re-sync users from CBS (run as the MFA schema owner).
-- Same as the admin page's "Import from CBS" (without enrolment): every POLY.USERSMSTR user with a mobile number
-- (POLY.CUSTOMERMASTER.REG_MOBILENO via USM_CUSTCODE) or a QR device id (USM_DEVICEID).
--   new user code      -> new MFA_USER row, STATUS 'A'
--   existing user code -> MOBILE_NO / DEVICE_ID refreshed from CBS where CBS has one, STATUS kept
-- Needs: GRANT SELECT ON POLY.USERSMSTR TO MFA_APP;  GRANT SELECT ON POLY.CUSTOMERMASTER TO MFA_APP;
-- Safe to run again.
-- =====================================================================

MERGE INTO MFA_USER m
USING (
    SELECT USER_CODE, MOBILE_NO, DEVICE_ID
      FROM (SELECT TRIM(u.USM_CODE) USER_CODE,
                   SUBSTR(TRIM(c.REG_MOBILENO), 1, 15) MOBILE_NO,
                   SUBSTR(TRIM(u.USM_DEVICEID), 1, 100) DEVICE_ID,
                   ROW_NUMBER() OVER (PARTITION BY TRIM(u.USM_CODE) ORDER BY u.ROWID) RN
              FROM POLY.USERSMSTR u
              LEFT JOIN POLY.CUSTOMERMASTER c ON c.CUSTOMERID = u.USM_CUSTCODE
             WHERE TRIM(u.USM_CODE) IS NOT NULL
               AND (TRIM(c.REG_MOBILENO) IS NOT NULL OR TRIM(u.USM_DEVICEID) IS NOT NULL))
     WHERE RN = 1                                          -- a user code listed twice: first row wins
) s
ON (m.USER_CODE = s.USER_CODE)
-- CBS wins where it has a value; a number / device entered on the admin page survives a CBS blank.
WHEN MATCHED THEN UPDATE SET m.MOBILE_NO = NVL(s.MOBILE_NO, m.MOBILE_NO), m.DEVICE_ID = NVL(s.DEVICE_ID, m.DEVICE_ID),
                             m.UPDATED_ON = SYSTIMESTAMP
WHEN NOT MATCHED THEN INSERT (USER_ID, USER_CODE, MOBILE_NO, DEVICE_ID, STATUS, CREATED_ON)
     VALUES (MFA_USER_SEQ.NEXTVAL, s.USER_CODE, s.MOBILE_NO, s.DEVICE_ID, 'A', SYSTIMESTAMP);

-- Optional: enrol every imported user for an app that has no row yet (QR if a device id is known, else SMS).
-- INSERT INTO MFA_USER_APP_CONFIG (UAC_ID, USER_ID, APP_CODE, PURPOSE, AUTH_TYPE, AUTH_ENABLED, CREATED_ON)
-- SELECT MFA_UAC_SEQ.NEXTVAL, u.USER_ID, 'EFT', 'LOGIN',
--        CASE WHEN u.DEVICE_ID IS NOT NULL THEN 'LEGACY_QR' ELSE 'SMS_OTP' END, 'Y', SYSTIMESTAMP
--   FROM MFA_USER u
--  WHERE NOT EXISTS (SELECT 1 FROM MFA_USER_APP_CONFIG c
--                     WHERE c.USER_ID = u.USER_ID AND c.APP_CODE = 'EFT' AND c.PURPOSE = 'LOGIN');

COMMIT;
