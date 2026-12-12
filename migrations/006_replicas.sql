BEGIN;
CREATE TABLE dse.local_replicas (
    tenant_id uuid NOT NULL,
    object_id uuid NOT NULL,
    version_id uuid NOT NULL,
    store_root text NOT NULL CHECK (store_root <> ''),
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, object_id, version_id, store_root),
    FOREIGN KEY (tenant_id, object_id, version_id) REFERENCES dse.versions
);
ALTER TABLE dse.local_replicas ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.local_replicas FORCE ROW LEVEL SECURITY;
CREATE POLICY replica_scope ON dse.local_replicas USING (tenant_id = dse.current_tenant())
    WITH CHECK (tenant_id = dse.current_tenant());
GRANT SELECT, INSERT, UPDATE ON dse.local_replicas TO dse_runtime;
CREATE FUNCTION dse.register_replica(p_tenant uuid, p_signer text, p_object uuid,
    p_version uuid, p_digest bytea, p_root text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(p_tenant, p_signer);
    IF NOT EXISTS (SELECT FROM dse.versions WHERE tenant_id = p_tenant AND object_id = p_object
                   AND id = p_version AND manifest_digest = p_digest) THEN
        RAISE EXCEPTION 'Replica version mismatch' USING ERRCODE = '22023';
    END IF;
    INSERT INTO dse.local_replicas (tenant_id, object_id, version_id, store_root)
        VALUES (p_tenant, p_object, p_version, p_root)
        ON CONFLICT (tenant_id, object_id, version_id, store_root)
        DO UPDATE SET verified_at = clock_timestamp();
    RETURN true;
END $$;
CREATE FUNCTION dse.replica_roots(p_tenant uuid, p_signer text, p_object uuid, p_version uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(p_tenant, p_signer);
    RETURN (SELECT COALESCE(jsonb_agg(store_root ORDER BY store_root), '[]'::jsonb)
        FROM dse.local_replicas WHERE tenant_id = p_tenant AND object_id = p_object AND version_id = p_version);
END $$;
REVOKE ALL ON FUNCTION dse.register_replica(uuid,text,uuid,uuid,bytea,text),
    dse.replica_roots(uuid,text,uuid,uuid) FROM PUBLIC;
ALTER FUNCTION dse.register_replica(uuid,text,uuid,uuid,bytea,text) OWNER TO dse_runtime;
ALTER FUNCTION dse.replica_roots(uuid,text,uuid,uuid) OWNER TO dse_runtime;
GRANT EXECUTE ON FUNCTION dse.register_replica(uuid,text,uuid,uuid,bytea,text),
    dse.replica_roots(uuid,text,uuid,uuid) TO dse_client;
COMMIT;
