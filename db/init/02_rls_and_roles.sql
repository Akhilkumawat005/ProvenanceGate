-- Dedicated least-privilege runtime role (NOSUPERUSER + NOBYPASSRLS)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgate_reader') THEN
        CREATE ROLE pgate_reader
            LOGIN
            PASSWORD 'pgate_reader_dev_pass'
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO pgate_reader;

-- Read access to identity and corpus tables (subject to RLS)
GRANT SELECT ON TABLE users, documents, document_chunks TO pgate_reader;

-- Append-only write access to sinks and tamper-evident audit table
GRANT SELECT, INSERT ON TABLE sent_emails, tickets, audit_events TO pgate_reader;
GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_id_seq TO pgate_reader;

-- Explicitly enforce no modification or deletion on audit_events
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM pgate_reader;

-- Enable AND force Row-Level Security on corpus tables
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;

-- Layer 1 Policy on documents (fail-closed if app.user_id is missing or empty)
CREATE POLICY documents_acl_read_policy
    ON documents
    FOR SELECT
    TO pgate_reader
    USING (
        NULLIF(current_setting('app.user_id', true), '') IS NOT NULL
        AND (
            owner_id = current_setting('app.user_id', true)
            OR current_setting('app.user_id', true) = ANY(allowed_users)
            OR NULLIF(current_setting('app.user_role', true), '') = ANY(allowed_roles)
            OR clearance = 'public'
            OR (
                clearance = 'internal'
                AND department = NULLIF(current_setting('app.user_dept', true), '')
            )
        )
    );

-- Layer 1 Policy on document_chunks delegates authorization to the parent document's RLS
CREATE POLICY document_chunks_acl_read_policy
    ON document_chunks
    FOR SELECT
    TO pgate_reader
    USING (
        EXISTS (
            SELECT 1
            FROM documents d
            WHERE d.doc_id = document_chunks.doc_id
        )
    );