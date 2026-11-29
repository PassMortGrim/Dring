-- Schéma initial du backend Dring.
-- Exécuté automatiquement au premier démarrage du conteneur PostgreSQL de dev.
-- Principe : le serveur ne stocke AUCUN contenu lisible, uniquement des
-- enveloppes chiffrées opaques et le minimum de métadonnées.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Utilisateurs : identité cryptographique Ed25519 (base64).
-- phone_hash : numéro haché Argon2id (identité vérifiée), NULL si pseudonyme.
CREATE TABLE IF NOT EXISTS users (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_key TEXT NOT NULL UNIQUE,
    phone_hash   TEXT UNIQUE,
    pseudonymous BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (pseudonymous OR phone_hash IS NOT NULL)
);

-- Appareils (multi-device, clé publique par appareil).
CREATE TABLE IF NOT EXISTS devices (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_pubkey TEXT NOT NULL,
    added_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Sessions : seul le hachage SHA-256 du jeton est stocké.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id  UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Boîtes aux lettres (store-and-forward asynchrone).
-- nonce unique = anti-replay ; expires_at = RGPD (30 jours max).
CREATE TABLE IF NOT EXISTS envelopes (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    recipient_device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    sender_user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext          BYTEA NOT NULL,
    nonce               TEXT NOT NULL UNIQUE,
    delivered           BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_envelopes_pending
    ON envelopes (recipient_device_id) WHERE delivered = FALSE;

-- Boîtes aux lettres du relais 0x10-0x12 (backend/internal/relay).
-- Enveloppes opaques E2EE ; destinataire/identifiant applicatif seulement ;
-- purge RGPD à l'expiration (purge périodique du relais et du job purge).
CREATE TABLE IF NOT EXISTS relay_envelopes (
    recipient   BYTEA   NOT NULL,
    id          BIGINT  NOT NULL,
    sender      BYTEA   NOT NULL,
    ciphertext  BYTEA   NOT NULL,
    created_at  BIGINT  NOT NULL,
    expires_at  BIGINT  NOT NULL,
    PRIMARY KEY (recipient, id)
);
CREATE INDEX IF NOT EXISTS idx_relay_envelopes_expires ON relay_envelopes (expires_at);

-- Signalements anti-arnaque (identité vérifiée).
CREATE TABLE IF NOT EXISTS reports (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    category    TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Métadonnées d'appels, purgées à J+7 (purge RGPD).
CREATE TABLE IF NOT EXISTS call_meta (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    caller_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    callee_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Blobs chiffrés (fichiers) ; production : MinIO.
CREATE TABLE IF NOT EXISTS media (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data       BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
