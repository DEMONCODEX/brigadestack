-- Canonical default rows Python fresh init_db seeds (user_version 51).
-- Do not edit by hand; regenerate with:
--   python3 engines/hub/schema/lockstep.py --capture-fresh
-- Timestamps use SQLite 'now' at second precision in this file; Rust replaces
-- that expression with its own clock's isoformat timestamp when it applies
-- the file, so a --test-clock-file stamps the seeded rows as Python would.

INSERT INTO "fleet_policy_meta" ("singleton", "current_revision", "updated_at", "updated_by") VALUES (1, 1, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), 'schema');
INSERT INTO "fleet_policy_revisions" ("revision", "schema", "digest", "document", "actor", "reason", "created_at", "parent_revision") VALUES (1, 'brigade.fleet_policy.v1', 'sha256:4c315a59a18e2654d2db552e7cb91fb679f8eae4bd32f1585d303acc7b8c00fb', '{"consumers":{},"defaults":{},"machines":{},"repositories":{},"routing":{"enabled":false,"inventory_collectors":{},"quota_pools":{},"quota_reserve_percent":4,"reservation_ttl_seconds":300,"telemetry_ttl_seconds":300,"workload_requirements":{}},"schema":"brigade.fleet_policy.v1","seats":{}}', 'schema', 'initial empty policy', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), NULL);
INSERT INTO "fleet_quota_meta" ("singleton", "version", "updated_at") VALUES (1, 0, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'));
INSERT INTO "model_consumer_defaults" ("consumer", "seat", "updated_at") VALUES ('brigade-run', '', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'));
INSERT INTO "model_consumer_defaults" ("consumer", "seat", "updated_at") VALUES ('t3-fleet', '', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'));
INSERT INTO "model_roster_meta" ("singleton", "revision", "updated_at", "updated_by") VALUES (1, 1, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), 'schema-v15');
INSERT INTO "retired_models" ("provider", "family", "match_kind", "permanent", "reason_code", "created_at") VALUES ('openai', 'gpt-5.4', 'family-prefix', 1, 'permanently-retired', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'));
INSERT INTO "retired_models" ("provider", "family", "match_kind", "permanent", "reason_code", "created_at") VALUES ('openai', 'gpt-5.5', 'family-prefix', 1, 'permanently-retired', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'));
INSERT INTO "work_schema_meta" ("key", "value") VALUES ('reconciled_version', '2');
INSERT INTO "sqlite_sequence" ("name", "seq") VALUES ('fleet_message_sends', 0);
