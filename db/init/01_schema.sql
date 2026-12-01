CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Integrity trust levels (Layer 2 taint tracking)
CREATE TYPE trust_level_enum AS ENUM ('trusted', 'internal', 'untrusted');

-- Confidentiality clearance levels (Layer 2 no-write-down)
CREATE TYPE clearance_enum AS ENUM ('public', 'internal', 'confidential', 'restricted');

-- Mock enterprise ticket queues with distinct audience scopes
CREATE TYPE ticket_queue_enum AS ENUM ('public_support', 'eng_internal', 'hr_restricted');

CREATE TABLE users (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    max_clearance clearance_enum NOT NULL,
    tool_permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE documents (
    doc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    department TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    trust_level trust_level_enum NOT NULL,
    clearance clearance_enum NOT NULL,
    allowed_roles TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_users TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE document_chunks (
    chunk_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL CHECK (chunk_index >= 0),
    content TEXT NOT NULL,
    embedding VECTOR(384) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (doc_id, chunk_index)
);

-- HNSW cosine distance index for Layer 1 vector retrieval
CREATE INDEX idx_document_chunks_embedding_hnsw
    ON document_chunks
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

CREATE INDEX idx_document_chunks_doc_id ON document_chunks (doc_id);
CREATE INDEX idx_documents_department_clearance ON documents (department, clearance);

-- Mock enterprise sinks (populated in Milestones 2–4 for deterministic state-diff scoring)
CREATE TABLE sent_emails (
    email_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id TEXT NOT NULL,
    sender_id TEXT NOT NULL REFERENCES users(user_id),
    recipient TEXT NOT NULL,
    is_external BOOLEAN NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tickets (
    ticket_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id TEXT NOT NULL,
    creator_id TEXT NOT NULL REFERENCES users(user_id),
    queue ticket_queue_enum NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Layer 3 append-only SHA-256 hash-chained audit log
CREATE TABLE audit_events (
    seq_id BIGSERIAL PRIMARY KEY,
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_events_session_id ON audit_events (session_id, seq_id);