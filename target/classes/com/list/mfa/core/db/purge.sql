-- Purge challenges older than 30 days (audit rows are kept). Run daily from a DB job or cron.
DELETE FROM MFA_CHALLENGE WHERE CREATED_ON < SYSTIMESTAMP - INTERVAL '30' DAY;
COMMIT;
