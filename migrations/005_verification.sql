BEGIN;
CREATE TABLE dse.verification_events (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT uuidv7(),
    object_id uuid NOT NULL,
    version_id uuid NOT NULL,
    principal_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('VERIFIED','MISSING','CORRUPT','UNAVAILABLE')),
    checked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, object_id, version_id) REFERENCES dse.versions
);
ALTER TABLE dse.verification_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.verification_events FORCE ROW LEVEL SECURITY;
CREATE POLICY verification_scope ON dse.verification_events USING (tenant_id = dse.current_tenant())
    WITH CHECK (tenant_id = dse.current_tenant());
GRANT SELECT, INSERT ON dse.verification_events TO dse_runtime;
CREATE INDEX verification_history ON dse.verification_events (tenant_id, object_id, version_id, checked_at DESC);

CREATE FUNCTION dse.version_page(p_tenant uuid, p_signer text, p_namespaces text[],
    p_after_object uuid, p_after_version uuid, p_limit integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(p_tenant, p_signer);
    IF p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'Invalid page limit' USING ERRCODE = '22023';
    END IF;
    RETURN (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.object_id, r.version_id), '[]'::jsonb) FROM (
        SELECT v.object_id, v.id AS version_id, o.namespace, c.store_root,
            encode(v.manifest_digest, 'hex') AS manifest_digest
        FROM dse.versions v
        JOIN dse.objects o ON (o.tenant_id, o.id) = (v.tenant_id, v.object_id)
        JOIN dse.commits c ON (c.tenant_id, c.object_id, c.version_id) = (v.tenant_id, v.object_id, v.id)
        WHERE v.tenant_id = p_tenant AND o.namespace = ANY(p_namespaces)
          AND (p_after_object IS NULL OR (v.object_id, v.id) > (p_after_object, p_after_version))
        ORDER BY v.object_id, v.id LIMIT p_limit
    ) r);
END $$;

CREATE FUNCTION dse.record_verification(p_tenant uuid, p_signer text, p_principal text,
    p_object uuid, p_version uuid, p_digest bytea, p_state text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE event_id uuid;
BEGIN
    PERFORM dse.bind_client(p_tenant, p_signer);
    IF NOT EXISTS (SELECT FROM dse.versions WHERE tenant_id = p_tenant AND object_id = p_object
                   AND id = p_version AND manifest_digest = p_digest) THEN
        RAISE EXCEPTION 'Catalog version mismatch' USING ERRCODE = '22023';
    END IF;
    INSERT INTO dse.verification_events (tenant_id, object_id, version_id, principal_id, state)
        VALUES (p_tenant, p_object, p_version, p_principal, p_state) RETURNING id INTO event_id;
    RETURN event_id;
END $$;
REVOKE ALL ON FUNCTION dse.version_page(uuid,text,text[],uuid,uuid,integer),
    dse.record_verification(uuid,text,text,uuid,uuid,bytea,text) FROM PUBLIC;
ALTER FUNCTION dse.version_page(uuid,text,text[],uuid,uuid,integer) OWNER TO dse_runtime;
ALTER FUNCTION dse.record_verification(uuid,text,text,uuid,uuid,bytea,text) OWNER TO dse_runtime;
GRANT EXECUTE ON FUNCTION dse.version_page(uuid,text,text[],uuid,uuid,integer),
    dse.record_verification(uuid,text,text,uuid,uuid,bytea,text) TO dse_client;
COMMIT;
