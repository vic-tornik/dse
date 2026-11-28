BEGIN;
CREATE TABLE dse.repair_events (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    object_id uuid NOT NULL,
    version_id uuid NOT NULL,
    principal_id text NOT NULL,
    repaired_files integer NOT NULL CHECK (repaired_files >= 0),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, object_id, version_id) REFERENCES dse.versions
);
ALTER TABLE dse.repair_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.repair_events FORCE ROW LEVEL SECURITY;
CREATE POLICY repair_scope ON dse.repair_events USING (tenant_id = dse.current_tenant())
    WITH CHECK (tenant_id = dse.current_tenant());
GRANT SELECT, INSERT ON dse.repair_events TO dse_runtime;
CREATE FUNCTION dse.record_repair(p_tenant uuid, p_signer text, p_principal text,
    p_id uuid, p_object uuid, p_version uuid, p_count integer, p_digest bytea)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE previous dse.repair_events%ROWTYPE;
BEGIN
    PERFORM dse.bind_client(p_tenant, p_signer);
    IF NOT EXISTS (SELECT FROM dse.versions WHERE tenant_id = p_tenant AND object_id = p_object
                   AND id = p_version AND manifest_digest = p_digest) THEN
        RAISE EXCEPTION 'Repair version mismatch' USING ERRCODE = '22023';
    END IF;
    INSERT INTO dse.repair_events (tenant_id, id, object_id, version_id, principal_id, repaired_files)
        VALUES (p_tenant, p_id, p_object, p_version, p_principal, p_count)
        ON CONFLICT (tenant_id, id) DO NOTHING;
    SELECT * INTO STRICT previous FROM dse.repair_events WHERE tenant_id = p_tenant AND id = p_id;
    IF (previous.object_id, previous.version_id, previous.principal_id, previous.repaired_files)
       IS DISTINCT FROM (p_object, p_version, p_principal, p_count) THEN
        RAISE EXCEPTION 'Repair ID reused' USING ERRCODE = '22023';
    END IF;
    RETURN p_id;
END $$;
REVOKE ALL ON FUNCTION dse.record_repair(uuid,text,text,uuid,uuid,uuid,integer,bytea) FROM PUBLIC;
ALTER FUNCTION dse.record_repair(uuid,text,text,uuid,uuid,uuid,integer,bytea) OWNER TO dse_runtime;
GRANT EXECUTE ON FUNCTION dse.record_repair(uuid,text,text,uuid,uuid,uuid,integer,bytea) TO dse_client;
COMMIT;
