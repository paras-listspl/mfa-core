-- =====================================================================
-- MFA - drop every MFA object (old 6-table mfa-service schema or the current one). DATA IS LOST.
-- Then run schema.sql + seed.sql. Errors for objects that do not exist are ignored.
-- =====================================================================
BEGIN
    FOR o IN (SELECT 'TABLE' t, 'MFA_CHALLENGE' n FROM DUAL UNION ALL
              SELECT 'TABLE', 'MFA_AUDIT' FROM DUAL UNION ALL
              SELECT 'TABLE', 'MFA_USER_APP_CONFIG' FROM DUAL UNION ALL
              SELECT 'TABLE', 'MFA_AUTH_CONFIG' FROM DUAL UNION ALL
              SELECT 'TABLE', 'MFA_USER' FROM DUAL UNION ALL
              SELECT 'TABLE', 'MFA_CONSUMER_APP' FROM DUAL UNION ALL
              SELECT 'SEQUENCE', 'MFA_APP_SEQ' FROM DUAL UNION ALL
              SELECT 'SEQUENCE', 'MFA_USER_SEQ' FROM DUAL UNION ALL
              SELECT 'SEQUENCE', 'MFA_UAC_SEQ' FROM DUAL UNION ALL
              SELECT 'SEQUENCE', 'MFA_AUDIT_SEQ' FROM DUAL) LOOP
        BEGIN
            EXECUTE IMMEDIATE 'DROP ' || o.t || ' ' || o.n || CASE o.t WHEN 'TABLE' THEN ' CASCADE CONSTRAINTS PURGE' END;
        EXCEPTION
            WHEN OTHERS THEN
                IF SQLCODE NOT IN (-942, -2289) THEN RAISE; END IF;   -- table / sequence does not exist
        END;
    END LOOP;
END;
/
