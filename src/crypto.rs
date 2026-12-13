//
// PBKDF2 derivation
//
use std::num::NonZeroU32;

use data_encoding::{Encoding, HEXLOWER};
use ring::{digest, hmac, pbkdf2};

const DIGEST_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const OUTPUT_LEN: usize = digest::SHA256_OUTPUT_LEN;

pub fn hash_password(secret: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; OUTPUT_LEN]; // Initialize array with zeros

    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::derive(DIGEST_ALG, iterations, salt, secret, &mut out);

    out
}

pub fn verify_password_hash(secret: &[u8], salt: &[u8], previous: &[u8], iterations: u32) -> bool {
    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::verify(DIGEST_ALG, iterations, salt, secret, previous).is_ok()
}

//
// HMAC
//
pub fn hmac_sign(key: &str, data: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
    let signature = hmac::sign(&key, data.as_bytes());

    HEXLOWER.encode(signature.as_ref())
}

//
// Random values
//

/// Return an array holding `N` random bytes.
pub fn get_random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};

    let mut array = [0; N];
    SystemRandom::new().fill(&mut array).expect("Error generating random values");

    array
}

/// Encode random bytes using the provided function.
pub fn encode_random_bytes<const N: usize>(e: &Encoding) -> String {
    e.encode(&get_random_bytes::<N>())
}

/// Generates a random string over a specified alphabet.
pub fn get_random_string(alphabet: &[u8], num_chars: usize) -> String {
    // Ref: https://rust-lang-nursery.github.io/rust-cookbook/algorithms/randomness.html
    use rand::RngExt;
    let mut rng = rand::rng();

    (0..num_chars)
        .map(|_| {
            let i = rng.random_range(0..alphabet.len());
            char::from(alphabet[i])
        })
        .collect()
}

/// Generates a random numeric string.
pub fn get_random_string_numeric(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789";
    get_random_string(ALPHABET, num_chars)
}

/// Generates a random alphanumeric string.
pub fn get_random_string_alphanum(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                              abcdefghijklmnopqrstuvwxyz\
                              0123456789";
    get_random_string(ALPHABET, num_chars)
}

pub fn generate_id<const N: usize>() -> String {
    encode_random_bytes::<N>(&HEXLOWER)
}

pub fn generate_send_file_id() -> String {
    // Send File IDs are globally scoped, so make them longer to avoid collisions.
    generate_id::<32>() // 256 bits
}

use crate::db::models::AttachmentId;
pub fn generate_attachment_id() -> AttachmentId {
    // Attachment IDs are scoped to a cipher, so they can be smaller.
    AttachmentId(generate_id::<10>()) // 80 bits
}

/// Generates a numeric token for email-based verifications.
pub fn generate_email_token(token_size: u8) -> String {
    get_random_string_numeric(token_size as usize)
}

/// Generates a personal API key.
/// Upstream uses 30 chars, which is ~178 bits of entropy.
pub fn generate_api_key() -> String {
    get_random_string_alphanum(30)
}

//
// Constant time compare
//
pub fn ct_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(a: T, b: U) -> bool {
    use subtle::ConstantTimeEq;
    a.as_ref().ct_eq(b.as_ref()).into()
}

//
// SHA256
//
pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, data).as_ref())
}

//
// Server-side secrets at rest
//

/// Prefix of server-side secrets encrypted with `DATABASE_SECRETS_KEY`, values without it are legacy plaintext.
pub const DB_SECRET_PREFIX: &str = "enc1:";

const DB_SECRET_NONCE_LEN: usize = 12;
const DB_SECRET_TAG_LEN: usize = 16;

/// The configured `DATABASE_SECRETS_KEY`, `None` while secrets are stored as plaintext. Validated at startup.
pub fn db_secrets_key() -> Option<&'static [u8; 32]> {
    static KEY: std::sync::LazyLock<Option<[u8; 32]>> =
        std::sync::LazyLock::new(|| crate::CONFIG.database_secrets_key().as_deref().and_then(parse_db_secrets_key));
    KEY.as_ref()
}

/// Parses `DATABASE_SECRETS_KEY`: 32 bytes, as standard Base64 (`openssl rand -base64 32`) or as 64 hex digits.
pub fn parse_db_secrets_key(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let bytes = if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        HEXLOWER.decode(value.to_ascii_lowercase().as_bytes()).ok()?
    } else {
        data_encoding::BASE64.decode(value.as_bytes()).ok()?
    };
    bytes.try_into().ok()
}

/// Encrypts `plain` with AES-256-GCM. `context` names the row and field the value belongs to and is authenticated as
/// associated data, so a ciphertext copied into another row (another user's TOTP secret, say) fails to decrypt.
pub fn seal_db_secret(key: &[u8; 32], context: &str, plain: &str) -> String {
    use openssl::symm::{Cipher, encrypt_aead};
    let mut nonce = [0u8; DB_SECRET_NONCE_LEN];
    openssl::rand::rand_bytes(&mut nonce).expect("Failed to generate a random nonce");
    let mut tag = [0u8; DB_SECRET_TAG_LEN];
    let ciphertext =
        encrypt_aead(Cipher::aes_256_gcm(), key, Some(&nonce), context.as_bytes(), plain.as_bytes(), &mut tag)
            .expect("AES-256-GCM encryption failed");
    let mut sealed = Vec::with_capacity(nonce.len() + ciphertext.len() + tag.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&tag);
    format!("{DB_SECRET_PREFIX}{}", data_encoding::BASE64.encode(&sealed))
}

/// Reverses [`seal_db_secret`]. `None` for a wrong key, a wrong `context` or a modified value.
pub fn open_db_secret(key: &[u8; 32], context: &str, stored: &str) -> Option<String> {
    use openssl::symm::{Cipher, decrypt_aead};
    let sealed = data_encoding::BASE64.decode(stored.strip_prefix(DB_SECRET_PREFIX)?.as_bytes()).ok()?;
    if sealed.len() < DB_SECRET_NONCE_LEN + DB_SECRET_TAG_LEN {
        return None;
    }
    let (nonce, rest) = sealed.split_at(DB_SECRET_NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - DB_SECRET_TAG_LEN);
    let plain = decrypt_aead(Cipher::aes_256_gcm(), key, Some(nonce), context.as_bytes(), ciphertext, tag).ok()?;
    String::from_utf8(plain).ok()
}

#[cfg(test)]
mod db_secret_tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn roundtrip_and_fresh_nonce() {
        let a = seal_db_secret(&KEY, "twofactor:1:0", "JBSWY3DPEHPK3PXP");
        let b = seal_db_secret(&KEY, "twofactor:1:0", "JBSWY3DPEHPK3PXP");
        assert!(a.starts_with(DB_SECRET_PREFIX));
        assert_ne!(a, b);
        assert_eq!(open_db_secret(&KEY, "twofactor:1:0", &a).as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn wrong_key_context_or_tampering_fail() {
        let sealed = seal_db_secret(&KEY, "twofactor:1:0", "secret");
        assert_eq!(open_db_secret(&[8u8; 32], "twofactor:1:0", &sealed), None);
        // Copying a ciphertext into another user's row
        assert_eq!(open_db_secret(&KEY, "twofactor:2:0", &sealed), None);
        let mut raw = data_encoding::BASE64.decode(&sealed.as_bytes()[DB_SECRET_PREFIX.len()..]).unwrap();
        raw[14] ^= 1;
        let tampered = format!("{DB_SECRET_PREFIX}{}", data_encoding::BASE64.encode(&raw));
        assert_eq!(open_db_secret(&KEY, "twofactor:1:0", &tampered), None);
        assert_eq!(open_db_secret(&KEY, "twofactor:1:0", "plaintext"), None);
    }

    #[test]
    fn key_formats() {
        assert_eq!(parse_db_secrets_key(&data_encoding::BASE64.encode(&KEY)), Some(KEY));
        assert_eq!(parse_db_secrets_key(&HEXLOWER.encode(&KEY)), Some(KEY));
        assert_eq!(parse_db_secrets_key(&HEXLOWER.encode(&KEY).to_uppercase()), Some(KEY));
        assert_eq!(parse_db_secrets_key("too short"), None);
        assert_eq!(parse_db_secrets_key(&data_encoding::BASE64.encode(&[1u8; 16])), None);
    }
}
