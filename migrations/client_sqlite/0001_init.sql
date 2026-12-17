-- Project_Communty_App — Client Local Encrypted Key-Value Store Initial Schema
-- Governed by ARCH-M2S1-001 §3.2 (Slice M2.1, Tier-1 Immutable Migration).
-- Strictly stores per-row XChaCha20-Poly1305 AEAD envelopes keyed by HKDF-SHA256 subkeys.
-- ZERO plaintext seeds, nsec, Spend PINs, or unencrypted community/profile metadata!

CREATE TABLE IF NOT EXISTS encrypted_kv (
    namespace TEXT NOT NULL CHECK (length(namespace) BETWEEN 1 AND 64),
    key TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 128),
    envelope_version INTEGER NOT NULL CHECK (envelope_version = 1),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 16),
    updated_at_unix INTEGER NOT NULL,
    PRIMARY KEY (namespace, key)
);

CREATE INDEX IF NOT EXISTS idx_encrypted_kv_ns ON encrypted_kv (namespace);
