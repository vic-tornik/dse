-- Encrypted staging and conditional publication of resumable uploads.
BEGIN;
CREATE TABLE dse.uploads (
    tenant_id uuid NOT NULL REFERENCES dse.tenants,
    id uuid NOT NULL DEFAULT uuidv7(),
    principal_id text NOT NULL,
    request_key uuid NOT NULL,
    object_id uuid NOT NULL,
    version_id uuid NOT NULL DEFAULT uuidv7(),
    parent_id uuid,
    namespace text NOT NULL CHECK (namespace ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    total_bytes bigint NOT NULL CHECK (total_bytes BETWEEN 0 AND 17179869184),
    expected_hash bytea CHECK (octet_length(expected_hash)=32),
    chunk_count integer GENERATED ALWAYS AS (((total_bytes + 4194303) / 4194304)::integer) STORED,
    state text NOT NULL DEFAULT 'OPEN' CHECK (state IN ('OPEN','READY','COMMITTED','FAILED','CANCELLED')),
    attempts integer NOT NULL DEFAULT 0,
    run_after timestamptz NOT NULL DEFAULT clock_timestamp(),
    error_code text,
    ordinal bigint,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, principal_id, request_key)
);
CREATE INDEX uploads_ready ON dse.uploads (tenant_id, principal_id, run_after, id) WHERE state='READY';
CREATE TABLE dse.upload_chunks (
    tenant_id uuid NOT NULL,
    upload_id uuid NOT NULL,
    idx integer NOT NULL CHECK (idx BETWEEN 0 AND 4095),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 29 AND 4194332),
    PRIMARY KEY (tenant_id, upload_id, idx),
    FOREIGN KEY (tenant_id, upload_id) REFERENCES dse.uploads
);
ALTER TABLE dse.uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.uploads FORCE ROW LEVEL SECURITY;
ALTER TABLE dse.upload_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.upload_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY upload_scope ON dse.uploads USING (tenant_id = dse.current_tenant());
CREATE POLICY chunk_scope ON dse.upload_chunks USING (tenant_id = dse.current_tenant());
GRANT SELECT, INSERT, UPDATE ON dse.uploads TO dse_runtime;
GRANT SELECT, INSERT, DELETE ON dse.upload_chunks TO dse_runtime;

CREATE FUNCTION dse.begin_upload(t uuid, s text, p text, k uuid, obj uuid, parent uuid, ns text, size bigint, expected bytea)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u dse.uploads%ROWTYPE;
BEGIN
    PERFORM dse.bind_client(t,s);
    PERFORM pg_advisory_xact_lock(hashtextextended(t::text || ':' || p, 0));
    SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND request_key=k;
    IF FOUND THEN
        IF (u.parent_id,u.namespace,u.total_bytes,u.expected_hash) IS DISTINCT FROM (parent,ns,size,expected)
           OR (parent IS NOT NULL AND u.object_id IS DISTINCT FROM obj)
           OR ((obj IS NULL) <> (parent IS NULL)) THEN
            RAISE EXCEPTION 'Session request changed' USING ERRCODE='DS003';
        END IF;
        RETURN u.id;
    END IF;
    IF ((obj IS NULL) <> (parent IS NULL)) THEN
        RAISE EXCEPTION 'Update requires object and parent' USING ERRCODE='22023';
    END IF;
    IF (SELECT count(*) FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND state IN ('OPEN','READY')) >= 8 THEN
        RAISE EXCEPTION 'Active session limit reached' USING ERRCODE='DS005';
    END IF;
    INSERT INTO dse.uploads (tenant_id,principal_id,request_key,object_id,parent_id,namespace,total_bytes,expected_hash)
        VALUES (t,p,k,coalesce(obj,uuidv7()),parent,ns,size,expected) RETURNING id INTO u.id;
    RETURN u.id;
END $$;

CREATE FUNCTION dse.upload_info(t uuid,s text,p text,sid uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    RETURN (SELECT (to_jsonb(u) - ARRAY['request_key','principal_id','tenant_id','run_after','expected_hash'])
        || jsonb_build_object('received',COALESCE((SELECT jsonb_agg(idx ORDER BY idx)
            FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid),'[]'::jsonb))
        FROM dse.uploads u WHERE tenant_id=t AND principal_id=p AND id=sid);
END $$;

-- Return the existing encrypted block on replay so the service can authenticate and compare it.
CREATE FUNCTION dse.put_upload_chunk(t uuid,s text,p text,sid uuid,i integer,body bytea)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u dse.uploads%ROWTYPE;
BEGIN
    PERFORM dse.bind_client(t,s);
    SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND id=sid FOR UPDATE;
    IF NOT FOUND OR u.state <> 'OPEN' THEN
        RAISE EXCEPTION 'Upload is closed' USING ERRCODE='DS002';
    END IF;
    IF i < 0 OR i >= u.chunk_count OR octet_length(body) <> 28 + least(4194304,u.total_bytes-i::bigint*4194304) THEN
        RAISE EXCEPTION 'Chunk size or index mismatch' USING ERRCODE='22023';
    END IF;
    INSERT INTO dse.upload_chunks VALUES (t,sid,i,body) ON CONFLICT DO NOTHING;
    IF FOUND THEN RETURN NULL; END IF;
    RETURN (SELECT ciphertext FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid AND idx=i);
END $$;

CREATE FUNCTION dse.request_upload(t uuid,s text,p text,sid uuid,cancel boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u dse.uploads%ROWTYPE;
BEGIN
    PERFORM dse.bind_client(t,s);
    SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND id=sid;
    IF u.state='OPEN' THEN
        SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND id=sid FOR UPDATE;
    END IF;
    IF u.id IS NULL THEN RETURN NULL; END IF;
    IF cancel AND u.state='CANCELLED' THEN RETURN u.state; END IF;
    IF NOT cancel AND u.state IN ('READY','COMMITTED','FAILED') THEN RETURN u.state; END IF;
    IF u.state <> 'OPEN' THEN RAISE EXCEPTION 'Upload is closed' USING ERRCODE='DS002'; END IF;
    IF cancel THEN
        DELETE FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid;
        u.state := 'CANCELLED';
    ELSE
        IF u.chunk_count <> (SELECT count(*) FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid) THEN
            RAISE EXCEPTION 'Missing chunks' USING ERRCODE='DS002';
        END IF;
        u.state := 'READY';
    END IF;
    UPDATE dse.uploads SET state=u.state WHERE tenant_id=t AND id=sid;
    RETURN u.state;
END $$;

-- Keep the transaction on this connection open until the attempt finishes.
CREATE FUNCTION dse.next_upload(t uuid,s text,p text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u dse.uploads%ROWTYPE;
BEGIN
    PERFORM dse.bind_client(t,s);
    SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND state='READY'
        AND run_after <= clock_timestamp() ORDER BY run_after,id FOR UPDATE SKIP LOCKED LIMIT 1;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN to_jsonb(u) || jsonb_build_object('expected_hash',encode(u.expected_hash,'hex'));
END $$;

CREATE FUNCTION dse.staged_chunk(t uuid,s text,p text,sid uuid,i integer)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    RETURN (SELECT c.ciphertext FROM dse.upload_chunks c JOIN dse.uploads u
        ON (u.tenant_id,u.id)=(c.tenant_id,c.upload_id)
        WHERE u.tenant_id=t AND u.principal_id=p AND u.id=sid AND u.state='READY' AND c.idx=i);
END $$;

CREATE FUNCTION dse.finish_upload(t uuid,s text,p text,sid uuid,m jsonb,h bytea,w bytea,root text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u dse.uploads%ROWTYPE; seq bigint;
BEGIN
    PERFORM dse.bind_client(t,s);
    SELECT * INTO u FROM dse.uploads WHERE tenant_id=t AND principal_id=p AND id=sid FOR UPDATE;
    IF NOT FOUND OR u.state <> 'READY'
       OR (m->>'object_id',m->>'version_id',m->>'namespace',m#>>'{media,logical_size}',m#>>'{extensions,dse.upload_id}')
       IS DISTINCT FROM (u.object_id::text,u.version_id::text,u.namespace,u.total_bytes::text,sid::text) THEN
        RAISE EXCEPTION 'Session manifest mismatch' USING ERRCODE='22023';
    END IF;
    seq := dse.commit_version(t,s,m,h,w,u.parent_id,root);
    UPDATE dse.uploads SET state='COMMITTED',ordinal=seq,error_code=NULL,attempts=attempts+1
        WHERE tenant_id=t AND id=sid;
    DELETE FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid;
    RETURN seq;
END $$;

CREATE FUNCTION dse.upload_failure(t uuid,s text,p text,sid uuid,reason text,retry boolean)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE next_state text;
BEGIN
    PERFORM dse.bind_client(t,s);
    UPDATE dse.uploads SET state=CASE WHEN retry AND attempts<4 THEN 'READY' ELSE 'FAILED' END,
        attempts=attempts+1,error_code=reason,
        run_after=clock_timestamp()+make_interval(secs=>power(2,least(attempts+1,5))::integer)
        WHERE tenant_id=t AND principal_id=p AND id=sid AND state='READY' RETURNING state INTO next_state;
    IF next_state='FAILED' THEN DELETE FROM dse.upload_chunks WHERE tenant_id=t AND upload_id=sid; END IF;
END $$;
ALTER FUNCTION dse.begin_upload(uuid,text,text,uuid,uuid,uuid,text,bigint,bytea) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.begin_upload(uuid,text,text,uuid,uuid,uuid,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.begin_upload(uuid,text,text,uuid,uuid,uuid,text,bigint,bytea) TO dse_client;
ALTER FUNCTION dse.upload_info(uuid,text,text,uuid) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.upload_info(uuid,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.upload_info(uuid,text,text,uuid) TO dse_client;
ALTER FUNCTION dse.put_upload_chunk(uuid,text,text,uuid,integer,bytea) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.put_upload_chunk(uuid,text,text,uuid,integer,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.put_upload_chunk(uuid,text,text,uuid,integer,bytea) TO dse_client;
ALTER FUNCTION dse.request_upload(uuid,text,text,uuid,boolean) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.request_upload(uuid,text,text,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.request_upload(uuid,text,text,uuid,boolean) TO dse_client;
ALTER FUNCTION dse.next_upload(uuid,text,text) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.next_upload(uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.next_upload(uuid,text,text) TO dse_client;
ALTER FUNCTION dse.staged_chunk(uuid,text,text,uuid,integer) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.staged_chunk(uuid,text,text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.staged_chunk(uuid,text,text,uuid,integer) TO dse_client;
ALTER FUNCTION dse.finish_upload(uuid,text,text,uuid,jsonb,bytea,bytea,text) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.finish_upload(uuid,text,text,uuid,jsonb,bytea,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.finish_upload(uuid,text,text,uuid,jsonb,bytea,bytea,text) TO dse_client;
ALTER FUNCTION dse.upload_failure(uuid,text,text,uuid,text,boolean) OWNER TO dse_runtime;
REVOKE ALL ON FUNCTION dse.upload_failure(uuid,text,text,uuid,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dse.upload_failure(uuid,text,text,uuid,text,boolean) TO dse_client;
COMMIT;
