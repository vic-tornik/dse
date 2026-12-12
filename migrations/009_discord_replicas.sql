BEGIN;
CREATE TABLE dse.discord_replicas (
    tenant_id uuid NOT NULL,
    object_id uuid NOT NULL,
    version_id uuid NOT NULL,
    channel_id text NOT NULL CHECK (channel_id ~ '^[1-9][0-9]{0,19}$'),
    bundle_digest bytea NOT NULL CHECK (octet_length(bundle_digest)=32),
    bundle_bytes integer NOT NULL CHECK (bundle_bytes BETWEEN 1 AND 8388608),
    message_id text CHECK (message_id ~ '^[1-9][0-9]{0,19}$'),
    attachment_id text CHECK (attachment_id ~ '^[1-9][0-9]{0,19}$'),
    CHECK (message_id IS NOT NULL OR attachment_id IS NULL),
    PRIMARY KEY (tenant_id, object_id, version_id, channel_id),
    FOREIGN KEY (tenant_id, object_id, version_id) REFERENCES dse.versions
);
ALTER TABLE dse.discord_replicas ENABLE ROW LEVEL SECURITY;
ALTER TABLE dse.discord_replicas FORCE ROW LEVEL SECURITY;
CREATE POLICY discord_replica_scope ON dse.discord_replicas USING (tenant_id=dse.current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON dse.discord_replicas TO dse_runtime;

CREATE FUNCTION dse.reserve_discord_replica(t uuid,s text,obj uuid,ver uuid,channel text,
                                            manifest_hash bytea, bundle bytea, bytes integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    IF NOT EXISTS (SELECT FROM dse.versions WHERE tenant_id=t AND object_id=obj AND id=ver
                   AND manifest_digest=manifest_hash) THEN
        RAISE EXCEPTION 'Replica version mismatch' USING ERRCODE='22023';
    END IF;
    INSERT INTO dse.discord_replicas (tenant_id,object_id,version_id,channel_id,bundle_digest,bundle_bytes)
        VALUES (t,obj,ver,channel,bundle,bytes) ON CONFLICT DO NOTHING;
    RETURN FOUND;
END $$;

CREATE FUNCTION dse.discord_replica(t uuid,s text,obj uuid,ver uuid,channel text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    RETURN (SELECT jsonb_build_object('digest',encode(bundle_digest,'hex'),'size',bundle_bytes,
                                      'message_id',message_id,'attachment_id',attachment_id)
        FROM dse.discord_replicas WHERE tenant_id=t AND object_id=obj AND version_id=ver AND channel_id=channel);
END $$;

CREATE FUNCTION dse.note_discord_message(t uuid,s text,obj uuid,ver uuid,channel text,
                                         bundle bytea,message text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    UPDATE dse.discord_replicas SET message_id=message
      WHERE tenant_id=t AND object_id=obj AND version_id=ver AND channel_id=channel AND bundle_digest=bundle
        AND (message_id IS NULL OR message_id=message) AND message IS NOT NULL;
    RETURN FOUND;
END $$;

CREATE FUNCTION dse.confirm_discord_replica(t uuid,s text,obj uuid,ver uuid,channel text,
                                            bundle bytea,message text,attachment text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    UPDATE dse.discord_replicas SET message_id=message,attachment_id=attachment
      WHERE tenant_id=t AND object_id=obj AND version_id=ver AND channel_id=channel AND bundle_digest=bundle
        AND (message_id IS NULL OR message_id=message)
        AND (attachment_id IS NULL OR attachment_id=attachment)
        AND message IS NOT NULL AND attachment IS NOT NULL;
    RETURN FOUND;
END $$;

-- Used only after a definite HTTP rejection of the original create request.
CREATE FUNCTION dse.release_discord_replica(t uuid,s text,obj uuid,ver uuid,channel text,bundle bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM dse.bind_client(t,s);
    DELETE FROM dse.discord_replicas WHERE tenant_id=t AND object_id=obj AND version_id=ver
        AND channel_id=channel AND bundle_digest=bundle AND message_id IS NULL;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION dse.reserve_discord_replica(uuid,text,uuid,uuid,text,bytea,bytea,integer),
    dse.discord_replica(uuid,text,uuid,uuid,text),
    dse.note_discord_message(uuid,text,uuid,uuid,text,bytea,text),
    dse.confirm_discord_replica(uuid,text,uuid,uuid,text,bytea,text,text),
    dse.release_discord_replica(uuid,text,uuid,uuid,text,bytea) FROM PUBLIC;
ALTER FUNCTION dse.reserve_discord_replica(uuid,text,uuid,uuid,text,bytea,bytea,integer) OWNER TO dse_runtime;
ALTER FUNCTION dse.discord_replica(uuid,text,uuid,uuid,text) OWNER TO dse_runtime;
ALTER FUNCTION dse.note_discord_message(uuid,text,uuid,uuid,text,bytea,text) OWNER TO dse_runtime;
ALTER FUNCTION dse.confirm_discord_replica(uuid,text,uuid,uuid,text,bytea,text,text) OWNER TO dse_runtime;
ALTER FUNCTION dse.release_discord_replica(uuid,text,uuid,uuid,text,bytea) OWNER TO dse_runtime;
GRANT EXECUTE ON FUNCTION dse.reserve_discord_replica(uuid,text,uuid,uuid,text,bytea,bytea,integer),
    dse.discord_replica(uuid,text,uuid,uuid,text),
    dse.note_discord_message(uuid,text,uuid,uuid,text,bytea,text),
    dse.confirm_discord_replica(uuid,text,uuid,uuid,text,bytea,text,text),
    dse.release_discord_replica(uuid,text,uuid,uuid,text,bytea) TO dse_client;
COMMIT;
