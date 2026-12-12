BEGIN;
ALTER TABLE dse.uploads ADD COLUMN last_activity timestamptz NOT NULL DEFAULT statement_timestamp();
ALTER TABLE dse.uploads DROP CONSTRAINT uploads_state_check;
ALTER TABLE dse.uploads ADD CHECK (state IN ('OPEN','READY','COMMITTED','FAILED','CANCELLED','EXPIRED'));
CREATE INDEX uploads_idle ON dse.uploads (tenant_id,principal_id,last_activity,id) WHERE state='OPEN';

CREATE FUNCTION dse.touch_upload() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE dse.uploads SET last_activity=clock_timestamp() WHERE tenant_id=NEW.tenant_id AND id=NEW.upload_id;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION dse.touch_upload() FROM PUBLIC;
CREATE TRIGGER upload_chunk_activity AFTER INSERT ON dse.upload_chunks
    FOR EACH ROW EXECUTE FUNCTION dse.touch_upload();

CREATE FUNCTION dse.expire_uploads(t uuid,s text,p text,hours integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE count_expired integer;
BEGIN
    PERFORM dse.bind_client(t,s);
    IF hours IS NULL OR hours NOT BETWEEN 1 AND 720 THEN
        RAISE EXCEPTION 'Upload expiry must be between 1 and 720 hours' USING ERRCODE='22023';
    END IF;
    WITH candidates AS (
        SELECT id FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND state='OPEN'
            AND last_activity <= statement_timestamp()-make_interval(hours=>hours)
            ORDER BY last_activity,id FOR UPDATE SKIP LOCKED LIMIT 32
    ), expired AS (
        UPDATE dse.uploads SET state='EXPIRED',error_code='UPLOAD_EXPIRED'
            WHERE tenant_id=t AND id IN (SELECT id FROM candidates) RETURNING id
    ), cleaned AS (
        DELETE FROM dse.upload_chunks WHERE tenant_id=t AND upload_id IN (SELECT id FROM expired)
    )
    SELECT count(*) INTO count_expired FROM expired;
    RETURN count_expired;
END $$;
REVOKE ALL ON FUNCTION dse.expire_uploads(uuid,text,text,integer) FROM PUBLIC;
ALTER FUNCTION dse.expire_uploads(uuid,text,text,integer) OWNER TO dse_runtime;
GRANT EXECUTE ON FUNCTION dse.expire_uploads(uuid,text,text,integer) TO dse_client;
COMMIT;
