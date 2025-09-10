# Secure Vault AES Encryption Design

This document explains how Secure Vault stores password data in MongoDB using industry-standard AES encryption.

Overview
- Algorithm: AES-256-GCM (authenticated encryption)
- Key derivation: Argon2id (password-based) or PBKDF2-SHA256 (master key fallback)
- Randomness: 32-byte salt, 12-byte nonce, 16-byte GCM tag
- Encoding: Base64-encoded JSON envelope, then base64 for safe storage

Data model stored in MongoDB
We store non-sensitive vault metadata in plaintext (for search/filter):
- user_id, vault_id, name, vault_type, is_active, created_at, updated_at, password_count

Sensitive payload is stored in `encrypted_data` field, which is an encrypted JSON of the full vault structure including each entry with:
- site_name
- username
- password
- url, notes, tags, timestamps

Encryption envelope structure
Each encrypted blob is a base64 string whose decoded JSON structure is:
{
  "salt": base64(salt),
  "nonce": base64(nonce),
  "ciphertext": base64(ciphertext),
  "tag": base64(gcm_tag),
  "version": "1.0",
  "algorithm": "AES-256-GCM",
  "kdf": "Argon2id" | "PBKDF2-SHA256"
}

Key derivation
1) With user password (preferred):
   - We derive a 32-byte key using Argon2id with parameters:
     - time_cost = 3
     - memory_cost = 65536 KiB (64 MB)
     - parallelism = 1
     - salt = 32 random bytes
   - This resists brute-force and GPU attacks.

2) Without user password (fallback / backward-compatible):
   - We derive a 32-byte key using PBKDF2-HMAC-SHA256 with 100,000 iterations
   - Salt = 32 random bytes
   - Base secret = server-side master key (from environment)

Encryption process (AES-256-GCM)
- Generate salt (32 bytes) and nonce (12 bytes)
- Derive key (per above)
- Encrypt plaintext bytes with AES-256-GCM using the nonce
- Collect ciphertext and the 16-byte authentication tag
- Return base64-encoded JSON envelope (then base64 again)

Decryption process
- Base64-decode and parse JSON envelope
- Re-derive key using the stored salt and selected KDF
- Initialize AES-256-GCM with the stored nonce and tag
- Decrypt ciphertext and verify tag (authenticity + integrity)

What is encrypted?
- Entire vault payload, including every password entry
- This ensures site_name and password fields are never stored in plaintext
- Only non-sensitive vault metadata (e.g., vault name and type) remains plaintext for UX/search

How passwords are protected in transit and at rest
- At rest: AES-256-GCM with per-blob salt and nonce
- In transit: Rely on HTTPS (TLS). Ensure your deployment terminates TLS properly.

Rotation & versioning
- The envelope contains `version` to allow evolution of KDF/parameters
- Rotating the master key requires re-encryption of stored payloads (future enhancement)

Operational guidance
- Set FLASK_SECRET_KEY and VAULT_MASTER_KEY in environment
- Prefer using user password-based Argon2id mode for maximum security
- Keep MongoDB network access restricted and require authentication

Security caveats
- Never log plaintext or decrypted payloads
- Do not expose `encrypted_data` outside of controlled APIs
- Enforce strong user passwords and rate limits on authentication

Reference implementation
- See: security/encryption.py (SecureVaultEncryption)
- Used by: database/mongodb_handler.py (encrypt/decrypt payload), app.py routes

