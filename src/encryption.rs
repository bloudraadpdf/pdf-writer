//! PDF encryption per ISO 32000-2 §7.6 (Standard Security Handler V=5,
//! revision 6 — "AESV3").
//!
//! Available behind the `encryption` Cargo feature. The default build
//! pulls no cryptographic dependencies.
//!
//! Encryption is opt-in per document: build the PDF as normal, call
//! [`Pdf::encrypt`](crate::Pdf::encrypt) with the desired passwords and
//! permission bits, and pdf-writer transparently encrypts every string and
//! stream it subsequently writes. The trailer's `/Encrypt` and `/ID`
//! entries are filled in automatically; if the caller has not supplied a
//! file identifier via [`Pdf::set_file_id`](crate::Pdf::set_file_id), a
//! random `/ID` is generated — never derived from the file encryption
//! key, which `/ID` (written in the clear, §7.6.2) would otherwise leak.
//!
//! # Algorithms
//!
//! Three ISO 32000-2 §7.6.4 algorithms back the implementation:
//!
//! - **Algorithm 2.B** (`compute_hash`, §7.6.4.3.4) — the iterative hash
//!   over an interleaved 64×(password ‖ K ‖ U) buffer encrypted with
//!   AES-128-CBC and then re-hashed with SHA-256/384/512 selected by the
//!   first 16 bytes of the ciphertext interpreted as a 128-bit unsigned
//!   sum mod 3. Deliberately slow to resist brute-force attacks.
//!
//! - **Algorithm 8 / 9** (`compute_u_ue`, `compute_o_oe`, §7.6.4.4.7 and
//!   §7.6.4.4.8) — derive the User and Owner password vectors (`/U`,
//!   `/O`, 48 bytes each) and the AES-256-CBC-wrapped file encryption
//!   keys (`/UE`, `/OE`, 32 bytes each).
//!
//! - **Algorithm 10** (`compute_perms`, §7.6.4.4.9) — encrypt the
//!   permission word together with an EncryptMetadata flag and a four-
//!   byte key validator under AES-256-ECB with the file key, producing
//!   the 16-byte `/Perms` entry that detects tampering with `/P`.
//!
//! # Per-string and per-stream encryption
//!
//! Strings (`(...)` or `<...>`) and stream bodies are wrapped with a
//! fresh random 16-byte IV and encrypted under AES-256-CBC with PKCS #7
//! padding using the file encryption key. The IV is prepended to the
//! ciphertext (ISO 32000-2 §7.6.3.3); the consumer recovers it from the
//! first 16 bytes. Streams report their post-encryption length as
//! `/Length`.

#[cfg(test)]
use aes::cipher::BlockDecryptMut;
use aes::cipher::{
    block_padding::Pkcs7, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit,
};
use aes::Aes256;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::*;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
#[cfg(test)]
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Length of the AES-256 file encryption key, in bytes.
pub(crate) const FILE_KEY_LEN: usize = 32;

/// Length of the IV prepended to every encrypted string and stream.
pub(crate) const IV_LEN: usize = 16;

/// Permission flags controlling what a viewer should let the user do
/// with an encrypted document.
///
/// These flags populate the `/P` entry of the `/Encrypt` dictionary
/// per ISO 32000-2 §7.6.4.2 Table 22. Bit numbering follows the spec
/// (bit 1 is the least-significant bit). The writer applies the
/// spec-mandated reserved-bit mask automatically: bits 1-2 are always
/// 0, while bits 7-8, bit 10 (deprecated) and bits 13-32 are always 1.
///
/// Permissions are advisory: a viewer that respects them will limit
/// what the user can do; one that ignores them can still extract
/// content. The `/Perms` entry (algorithm 10) detects tampering with
/// the bit pattern itself.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Permissions(u32);

impl Permissions {
    /// No operations permitted beyond the spec-mandated minimum.
    pub const NONE: Self = Self(0);

    /// Allow printing the document (low resolution if
    /// [`HIGH_QUALITY_PRINT`](Self::HIGH_QUALITY_PRINT) is absent).
    /// Bit 3.
    pub const PRINT: Self = Self(1 << 2);

    /// Allow modifying the document — adding, deleting and rotating
    /// pages, plus content edits. Bit 4.
    pub const MODIFY: Self = Self(1 << 3);

    /// Allow extracting (copying) text and graphics from the document.
    /// Bit 5.
    pub const COPY: Self = Self(1 << 4);

    /// Allow adding or modifying annotations, including filling form
    /// fields. Bit 6.
    pub const ADD_ANNOT: Self = Self(1 << 5);

    /// Allow filling form fields, even if [`ADD_ANNOT`](Self::ADD_ANNOT)
    /// is absent. Bit 9.
    pub const FILL_FORM: Self = Self(1 << 8);

    /// Reserved by ISO 32000-2 (was "extract for accessibility" in
    /// older revisions; PDF 2.0 requires this bit to be set). Bit 10.
    pub const ACCESSIBILITY: Self = Self(1 << 9);

    /// Allow assembling the document (inserting, rotating, or deleting
    /// pages and creating bookmarks or thumbnail images). Bit 11.
    pub const ASSEMBLE: Self = Self(1 << 10);

    /// Allow high-resolution printing. Only meaningful when
    /// [`PRINT`](Self::PRINT) is also set. Bit 12.
    pub const HIGH_QUALITY_PRINT: Self = Self(1 << 11);

    /// Union of two permission sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `self` includes every flag in `other`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Encode `self` as the signed 32-bit integer stored in `/P`,
    /// applying the spec-mandated mask on reserved bits.
    pub(crate) fn to_p(self) -> i32 {
        // ISO 32000-2 §7.6.4.2 Table 22 (revision 3+):
        //  - Bits 1, 2    reserved, shall be 0
        //  - Bit  3       Print
        //  - Bit  4       Modify
        //  - Bit  5       Copy / extract
        //  - Bit  6       Add or modify annotations
        //  - Bits 7, 8    reserved, shall be 1
        //  - Bit  9       Fill form fields
        //  - Bit 10       deprecated (was "extract for accessibility");
        //                 "PDF writers shall always set this bit to 1"
        //  - Bit 11       Assemble
        //  - Bit 12       Print high quality
        //  - Bits 13-32   reserved, shall be 1
        // User-controllable permission bits (positions 3-6, 9, 11, 12).
        const USER_MASK: u32 =
            (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 10) | (1 << 11);
        // Reserved bits the spec requires to be 1: positions 7-8, the
        // deprecated bit 10, and the high word 13-32.
        const FORCED_ONES: u32 = (1 << 6) | (1 << 7) | (1 << 9) | 0xFFFF_F000;
        ((self.0 & USER_MASK) | FORCED_ONES) as i32
    }
}

impl std::ops::BitOr for Permissions {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for Permissions {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Configuration for [`Pdf::encrypt`](crate::Pdf::encrypt).
///
/// `user_password` and `owner_password` are the raw bytes used as
/// input to algorithm 2.B. Passwords longer than 127 bytes are
/// truncated to 127 bytes before hashing, per ISO 32000-2 §7.6.4.3.3
/// (Algorithm 2.A, step b). The truncation is enforced at derivation
/// time, so it holds regardless of how these parameters were built.
/// For Unicode passwords the caller is responsible for SASLprep
/// normalisation (RFC 4013) before constructing the parameters.
#[derive(Clone)]
pub struct EncryptionParameters {
    /// Bytes of the user password. May be empty.
    pub user_password: Vec<u8>,
    /// Bytes of the owner password. Owner password verification is
    /// what a viewer uses to unlock the full permission set.
    pub owner_password: Vec<u8>,
    /// Permission flags applied when the user password is supplied.
    /// See [`Permissions`].
    pub permissions: Permissions,
    /// When `false`, the document's metadata stream is left
    /// unencrypted so that indexers can read the catalog's `/Metadata`
    /// stream without the password. When `true` (the default in this
    /// implementation), the metadata stream is encrypted alongside
    /// every other stream.
    pub encrypt_metadata: bool,
}

impl std::fmt::Debug for EncryptionParameters {
    // Never print the passwords: a `Debug` of these parameters must not leak
    // the user or owner secret into logs or panic messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionParameters")
            .field("user_password", &"<redacted>")
            .field("owner_password", &"<redacted>")
            .field("permissions", &self.permissions)
            .field("encrypt_metadata", &self.encrypt_metadata)
            .finish()
    }
}

impl EncryptionParameters {
    /// Create parameters with the given passwords and no permissions
    /// (the most restrictive configuration), encrypting metadata.
    pub fn new(
        user_password: impl Into<Vec<u8>>,
        owner_password: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            user_password: clamp_password(user_password.into()),
            owner_password: clamp_password(owner_password.into()),
            permissions: Permissions::NONE,
            encrypt_metadata: true,
        }
    }

    /// Set the permission flags. Default is [`Permissions::NONE`].
    pub fn with_permissions(mut self, permissions: Permissions) -> Self {
        self.permissions = permissions;
        self
    }

    /// Set whether to encrypt the document's metadata stream. Default
    /// is `true`.
    pub fn with_encrypt_metadata(mut self, encrypt: bool) -> Self {
        self.encrypt_metadata = encrypt;
        self
    }
}

fn clamp_password(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() > 127 {
        bytes.truncate(127);
    }
    bytes
}

/// Generate a random 32-byte file identifier as two 16-byte halves for
/// the trailer `/ID` of an encrypted document that has none set.
///
/// The value MUST be independent of the file encryption key: `/ID` is
/// written in the clear (ISO 32000-2 §7.6.2 exempts it from
/// encryption), and under V=5/R=6 the key is recovered from `/UE` or
/// `/OE` (Algorithm 2.A), never from `/ID`.
pub(crate) fn random_id_pair() -> ([u8; 16], [u8; 16]) {
    let mut rng = OsRng;
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut a);
    rng.fill_bytes(&mut b);
    (a, b)
}

/// The encryption material (file encryption key, `/U` `/O` `/UE` `/OE`
/// `/Perms`) computed by algorithm 11 from an [`EncryptionParameters`].
///
/// This is an opaque, cheaply-cloneable handle. Derive it once with
/// [`EncryptionState::derive`] and share the same value between a
/// [`Pdf`](crate::Pdf) (via [`Pdf::encrypt_with_state`](crate::Pdf::encrypt_with_state))
/// and every content [`Chunk`](crate::Chunk) built separately (via
/// [`Chunk::set_encryption`](crate::Chunk::set_encryption)) so that all of a
/// document's strings and streams are encrypted under one key. Because the
/// AESV3 cipher uses the file key directly (with a fresh random IV per value)
/// and never derives a per-object key, the same state encrypts every object
/// regardless of its final object number.
#[derive(Clone)]
pub struct EncryptionState {
    pub(crate) file_key: [u8; FILE_KEY_LEN],
    pub(crate) u: [u8; 48],
    pub(crate) ue: [u8; 32],
    pub(crate) o: [u8; 48],
    pub(crate) oe: [u8; 32],
    pub(crate) perms: [u8; 16],
    pub(crate) permissions: Permissions,
    pub(crate) encrypt_metadata: bool,
}

impl std::fmt::Debug for EncryptionState {
    // Never print the derived key material (file key, /U /UE /O /OE /Perms).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionState")
            .field("file_key", &"<redacted>")
            .field("u", &"<redacted>")
            .field("ue", &"<redacted>")
            .field("o", &"<redacted>")
            .field("oe", &"<redacted>")
            .field("perms", &"<redacted>")
            .field("permissions", &self.permissions)
            .field("encrypt_metadata", &self.encrypt_metadata)
            .finish()
    }
}

impl EncryptionState {
    /// Derive everything algorithm 11 needs from the user-supplied
    /// parameters, drawing random salts and the file encryption key
    /// from the operating system's RNG.
    pub fn derive(params: &EncryptionParameters) -> Self {
        // Clamp on the consuming path so the 127-byte limit (ISO 32000-2
        // §7.6.4.3.3, Algorithm 2.A step b) holds even when the public
        // `EncryptionParameters` fields were set by struct literal or
        // mutated after `new()`.
        let user_password = clamp_password(params.user_password.clone());
        let owner_password = clamp_password(params.owner_password.clone());

        let mut rng = OsRng;

        let mut file_key = [0u8; FILE_KEY_LEN];
        rng.fill_bytes(&mut file_key);

        let mut uvs = [0u8; 8];
        let mut uks = [0u8; 8];
        let mut ovs = [0u8; 8];
        let mut oks = [0u8; 8];
        rng.fill_bytes(&mut uvs);
        rng.fill_bytes(&mut uks);
        rng.fill_bytes(&mut ovs);
        rng.fill_bytes(&mut oks);

        let (u, ue) = compute_u_ue(&user_password, &uvs, &uks, &file_key);
        let (o, oe) = compute_o_oe(&owner_password, &ovs, &oks, &u, &file_key);

        let perms = compute_perms(&file_key, params.permissions, params.encrypt_metadata);

        Self {
            file_key,
            u,
            ue,
            o,
            oe,
            perms,
            permissions: params.permissions,
            encrypt_metadata: params.encrypt_metadata,
        }
    }

    /// Encrypt one PDF string or stream body. The 16-byte IV is
    /// prepended to the ciphertext (ISO 32000-2 §7.6.3.3 / Algorithm 1.A).
    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = [0u8; IV_LEN];
        OsRng.fill_bytes(&mut iv);
        self.encrypt_with_iv(plaintext, &iv)
    }

    /// Encrypt with a caller-supplied IV. Only useful for testing
    /// against known vectors — production code always uses
    /// [`Self::encrypt`].
    pub(crate) fn encrypt_with_iv(&self, plaintext: &[u8], iv: &[u8; IV_LEN]) -> Vec<u8> {
        let cipher = Aes256CbcEnc::new(&self.file_key.into(), iv.into());
        let ciphertext = cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let mut output = Vec::with_capacity(IV_LEN + ciphertext.len());
        output.extend_from_slice(iv);
        output.extend_from_slice(&ciphertext);
        output
    }
}

/// Compute the User Password (U) and Encrypted File Key (UE) entries,
/// per ISO 32000-2 §7.6.4.4.7 (Algorithm 8).
fn compute_u_ue(
    password: &[u8],
    uvs: &[u8; 8],
    uks: &[u8; 8],
    file_key: &[u8; FILE_KEY_LEN],
) -> ([u8; 48], [u8; 32]) {
    let u_hash = compute_hash(password, uvs, None);
    let mut u = [0u8; 48];
    u[..32].copy_from_slice(&u_hash);
    u[32..40].copy_from_slice(uvs);
    u[40..48].copy_from_slice(uks);

    let ue_key = compute_hash(password, uks, None);
    let ue = aes_256_cbc_no_padding(&ue_key, &[0u8; IV_LEN], file_key);

    let mut ue_out = [0u8; 32];
    ue_out.copy_from_slice(&ue);
    (u, ue_out)
}

/// Compute the Owner Password (O) and Encrypted File Key (OE) entries,
/// per ISO 32000-2 §7.6.4.4.8 (Algorithm 9). Owner derivation feeds
/// the 48-byte User value into the iterative hash as the additional
/// input (`UDS`).
fn compute_o_oe(
    password: &[u8],
    ovs: &[u8; 8],
    oks: &[u8; 8],
    u: &[u8; 48],
    file_key: &[u8; FILE_KEY_LEN],
) -> ([u8; 48], [u8; 32]) {
    let o_hash = compute_hash(password, ovs, Some(u));
    let mut o = [0u8; 48];
    o[..32].copy_from_slice(&o_hash);
    o[32..40].copy_from_slice(ovs);
    o[40..48].copy_from_slice(oks);

    let oe_key = compute_hash(password, oks, Some(u));
    let oe = aes_256_cbc_no_padding(&oe_key, &[0u8; IV_LEN], file_key);

    let mut oe_out = [0u8; 32];
    oe_out.copy_from_slice(&oe);
    (o, oe_out)
}

/// Compute the Perms entry, per ISO 32000-2 §7.6.4.4.9 (Algorithm 10).
fn compute_perms(
    file_key: &[u8; FILE_KEY_LEN],
    permissions: Permissions,
    encrypt_metadata: bool,
) -> [u8; 16] {
    let p = permissions.to_p() as u32;
    let mut plaintext = [0u8; 16];
    plaintext[0..4].copy_from_slice(&p.to_le_bytes());
    plaintext[4..8].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    plaintext[8] = if encrypt_metadata { b'T' } else { b'F' };
    plaintext[9] = b'a';
    plaintext[10] = b'd';
    plaintext[11] = b'b';
    OsRng.fill_bytes(&mut plaintext[12..16]);

    let cipher = Aes256::new(file_key.into());
    let mut block =
        aes::cipher::generic_array::GenericArray::clone_from_slice(&plaintext);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

/// Algorithm 2.B — the deliberately-slow iterative hash that ISO
/// 32000-2 §7.6.4.3.4 specifies for revision 6 password validation
/// and key wrapping.
///
/// Returns the first 32 bytes of the final K, suitable as an AES-256
/// key. `u` is the 48-byte User value when used during owner
/// derivation, `None` when used during user derivation.
fn compute_hash(password: &[u8], salt: &[u8], u: Option<&[u8; 48]>) -> [u8; 32] {
    let mut k: Vec<u8> = {
        let mut hasher = Sha256::new();
        hasher.update(password);
        hasher.update(salt);
        if let Some(u) = u {
            hasher.update(u);
        }
        hasher.finalize().to_vec()
    };

    let chunk_len = password.len() + k.len() + u.map_or(0, |u| u.len());
    debug_assert!(chunk_len > 0);
    let mut k1 = Vec::with_capacity(chunk_len * 64);

    for round in 0u32.. {
        // K1 = (password || K || U) repeated 64 times.
        k1.clear();
        // K's length changes between rounds (32 / 48 / 64 bytes
        // depending on which SHA-2 variant produced it last round),
        // so the per-round buffer length depends on the current K.
        let per_chunk = password.len() + k.len() + u.map_or(0, |u| u.len());
        k1.reserve(per_chunk * 64);
        for _ in 0..64 {
            k1.extend_from_slice(password);
            k1.extend_from_slice(&k);
            if let Some(u) = u {
                k1.extend_from_slice(u);
            }
        }

        // Encrypt K1 with AES-128-CBC, key = K[0..16], IV = K[16..32].
        // K1 length is always a multiple of 16 because per_chunk * 64
        // is always a multiple of 16 (64 is a multiple of 16 only when
        // per_chunk is; but per_chunk * 64 = per_chunk * 16 * 4 which
        // is always a multiple of 16).
        let aes_key = &k[0..16];
        let aes_iv: [u8; 16] = k[16..32].try_into().expect("K is at least 32 bytes");
        let e = aes_128_cbc_no_padding(aes_key, &aes_iv, &k1);

        // sum (first 16 bytes of E interpreted as 128-bit big-endian
        // unsigned integer) mod 3 — but since (256^16 - 1) mod 3 == 0
        // and the modulus is small, we can just sum the bytes mod 3:
        // 256 ≡ 1 (mod 3), so the BE digit sum modulo 3 collapses to
        // the byte sum modulo 3.
        let sum_mod_3 = e[..16].iter().map(|&b| b as u32).sum::<u32>() % 3;

        k = match sum_mod_3 {
            0 => Sha256::digest(&e).to_vec(),
            1 => Sha384::digest(&e).to_vec(),
            2 => Sha512::digest(&e).to_vec(),
            _ => unreachable!(),
        };

        // Stop condition (ISO 32000-2 §7.6.4.3.4, Algorithm 2.B steps
        // e–f): once at least 64 rounds are done, stop when the last
        // byte of E is ≤ (round number) - 32. The spec's 1-based "round
        // number" equals this 0-based `round` + 1, so the mandatory-64
        // gate is `round >= 63` and the threshold is `round - 31`
        // (= round_number - 32). This matches the interoperable
        // pdf.js / HexaPDF form `i >= 64 && last <= i - 32`.
        if round >= 63 {
            let last = *e.last().expect("E is non-empty");
            if (last as i32) <= (round as i32 - 31) {
                break;
            }
        }
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&k[..32]);
    out
}

/// AES-128-CBC, no padding. `data.len()` must be a multiple of 16.
fn aes_128_cbc_no_padding(key: &[u8], iv: &[u8; IV_LEN], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "CBC no-padding requires block-aligned input");
    let cipher = Aes128CbcEnc::new(key.into(), iv.into());
    let mut buf = data.to_vec();
    let n = buf.len();
    cipher
        .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf, n)
        .expect("input is exactly block-aligned");
    buf
}

/// AES-256-CBC, no padding. `data.len()` must be a multiple of 16.
fn aes_256_cbc_no_padding(key: &[u8], iv: &[u8; IV_LEN], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "CBC no-padding requires block-aligned input");
    let cipher = Aes256CbcEnc::new(key.into(), iv.into());
    let mut buf = data.to_vec();
    let n = buf.len();
    cipher
        .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf, n)
        .expect("input is exactly block-aligned");
    buf
}

/// Writer for the `/Encrypt` dictionary, ISO 32000-2 §7.6.4 Table 21.
///
/// Created by [`Pdf::encrypt`](crate::Pdf::encrypt); callers normally
/// do not construct this directly.
pub struct Encrypt<'a> {
    dict: Dict<'a>,
}

writer!(Encrypt: |obj| Self { dict: obj.dict() });

impl Encrypt<'_> {
    /// Populate the dict with every entry algorithm 11 (`V=5`, `R=6`,
    /// AES-256) requires.
    pub(crate) fn standard(&mut self, state: &EncryptionState) -> &mut Self {
        self.pair(Name(b"Filter"), Name(b"Standard"));
        self.pair(Name(b"V"), 5);
        self.pair(Name(b"R"), 6);
        // /Length is the key length in bits.
        self.pair(Name(b"Length"), 256);
        self.pair(Name(b"P"), state.permissions.to_p());
        self.pair(Name(b"U"), Str(&state.u));
        self.pair(Name(b"O"), Str(&state.o));
        self.pair(Name(b"UE"), Str(&state.ue));
        self.pair(Name(b"OE"), Str(&state.oe));
        self.pair(Name(b"Perms"), Str(&state.perms));
        if !state.encrypt_metadata {
            self.pair(Name(b"EncryptMetadata"), false);
        }
        // /StmF and /StrF select the crypt filter the security
        // handler uses for streams and strings respectively; /EFF
        // applies the same filter to embedded file streams.
        self.pair(Name(b"StmF"), Name(b"StdCF"));
        self.pair(Name(b"StrF"), Name(b"StdCF"));
        self.pair(Name(b"EFF"), Name(b"StdCF"));
        // /CF: the single AESV3 crypt filter that both /StmF, /StrF,
        // and /EFF reference.
        let mut cf = self.insert(Name(b"CF")).dict();
        let mut std_cf = cf.insert(Name(b"StdCF")).dict();
        std_cf.pair(Name(b"Type"), Name(b"CryptFilter"));
        std_cf.pair(Name(b"CFM"), Name(b"AESV3"));
        std_cf.pair(Name(b"AuthEvent"), Name(b"DocOpen"));
        // /Length on a CryptFilter is in BYTES, distinct from the
        // top-level /Length in bits.
        std_cf.pair(Name(b"Length"), 32);
        std_cf.finish();
        cf.finish();
        self
    }
}

deref!('a, Encrypt<'a> => Dict<'a>, dict);

#[cfg(test)]
mod tests {
    use super::*;

    fn perms_full() -> Permissions {
        Permissions::PRINT
            | Permissions::MODIFY
            | Permissions::COPY
            | Permissions::ADD_ANNOT
            | Permissions::FILL_FORM
            | Permissions::ACCESSIBILITY
            | Permissions::ASSEMBLE
            | Permissions::HIGH_QUALITY_PRINT
    }

    #[test]
    fn permissions_to_p_sets_reserved_bits() {
        // With no permissions, /P is exactly the spec-mandated
        // reserved-1 bits (ISO 32000-2 Table 22): positions 7-8, the
        // deprecated bit 10, and the high word 13-32; every permission
        // bit is 0. 0xFFFFF000 | (1<<6) | (1<<7) | (1<<9) = 0xFFFFF2C0.
        let bits = Permissions::NONE.to_p() as u32;
        assert_eq!(Permissions::NONE.to_p(), 0xFFFF_F2C0u32 as i32);
        assert_eq!(bits & (1 << 6), 1 << 6, "bit 7 (reserved) must be 1");
        assert_eq!(bits & (1 << 7), 1 << 7, "bit 8 (reserved) must be 1");
        assert_eq!(bits & (1 << 9), 1 << 9, "bit 10 must always be 1");
        assert_eq!(bits & 0xFFFF_F000, 0xFFFF_F000, "bits 13-32 must be 1");
        assert_eq!(bits & 0b11, 0, "bits 1, 2 (reserved) must be 0");
    }

    #[test]
    fn compute_hash_algorithm_2b_known_answer() {
        // Known-answer test for Algorithm 2.B — the deliberately-slow key
        // derivation hash (ISO 32000-2 §7.6.4.3.4). The expected digest was
        // produced by an INDEPENDENT reference implementation: a self-contained
        // Python AES-128 (validated against the FIPS-197 AES-128 vector) driving
        // the same encrypt / mod-3 SHA-2 / stop-condition loop, sharing no code
        // with the `aes` and `sha2` crates this module uses. Fixed inputs
        // exercise the user-password path: password = b"password",
        // salt = 00 01 .. 07, no owner-user hash.
        let out = compute_hash(b"password", &[0, 1, 2, 3, 4, 5, 6, 7], None);
        assert_eq!(
            out,
            [
                0xbb, 0xa2, 0xc9, 0xd8, 0xe7, 0x68, 0x12, 0x06, 0x75, 0x1a, 0x9b, 0xb3, 0x9f, 0x2c,
                0xf5, 0xeb, 0x40, 0x8f, 0x48, 0xfc, 0x2d, 0x3a, 0x44, 0xd1, 0x53, 0xbc, 0x2f, 0xff,
                0xaf, 0x9c, 0xc8, 0x7c,
            ]
        );
    }

    #[test]
    fn permissions_to_p_masks_off_invalid_bits() {
        // A bogus all-ones low byte: reserved bits 1-2 shall be 0,
        // reserved bits 7-8 shall be 1, and permission bits 3-6 pass
        // through unchanged (ISO 32000-2 Table 22).
        let p = Permissions(0b1111_1111u32);
        let bits = p.to_p() as u32;
        assert_eq!(bits & 0b11, 0, "bits 1, 2 (reserved) must be 0");
        assert_eq!(bits & (1 << 6), 1 << 6, "bit 7 (reserved) must be 1");
        assert_eq!(bits & (1 << 7), 1 << 7, "bit 8 (reserved) must be 1");
        assert_eq!(bits & 0b0011_1100, 0b0011_1100, "permission bits 3-6 pass through");
    }

    #[test]
    fn encryption_state_roundtrip() {
        // Derive once, encrypt a known plaintext, decrypt it with the
        // same key — proves the IV bookkeeping is internally
        // consistent.
        let params =
            EncryptionParameters::new("alice", "bob").with_permissions(perms_full());
        let state = EncryptionState::derive(&params);
        let plaintext = b"hello, encrypted PDF world!";
        let ciphertext = state.encrypt(plaintext);

        assert!(ciphertext.len() >= IV_LEN + 16);
        let (iv, ct) = ciphertext.split_at(IV_LEN);
        let cipher = Aes256CbcDec::new(&state.file_key.into(), iv.into());
        let recovered =
            cipher.decrypt_padded_vec_mut::<Pkcs7>(ct).expect("padding intact");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn encryption_state_two_encryptions_use_different_ivs() {
        let params = EncryptionParameters::new("alice", "bob");
        let state = EncryptionState::derive(&params);
        let a = state.encrypt(b"same plaintext");
        let b = state.encrypt(b"same plaintext");
        assert_ne!(&a[..IV_LEN], &b[..IV_LEN], "IVs must be unique per string/stream");
        assert_ne!(a, b, "ciphertexts must differ when IVs differ");
    }

    #[test]
    fn algorithm_2b_is_deterministic() {
        // Algorithm 2.B is a pure function of its inputs; the same
        // password and salt must produce the same 32-byte hash.
        let salt = [0u8; 8];
        let a = compute_hash(b"password", &salt, None);
        let b = compute_hash(b"password", &salt, None);
        assert_eq!(a, b);
    }

    #[test]
    fn algorithm_2b_differs_on_different_password() {
        let salt = [0u8; 8];
        let a = compute_hash(b"password", &salt, None);
        let b = compute_hash(b"different", &salt, None);
        assert_ne!(a, b);
    }

    #[test]
    fn algorithm_2b_user_value_changes_owner_hash() {
        let salt = [7u8; 8];
        let u_one = [1u8; 48];
        let u_two = [2u8; 48];
        let a = compute_hash(b"owner-pw", &salt, Some(&u_one));
        let b = compute_hash(b"owner-pw", &salt, Some(&u_two));
        assert_ne!(a, b);
    }

    #[test]
    fn empty_passwords_are_supported() {
        // ISO 32000-2 explicitly allows empty passwords; the standard
        // security handler must not panic on that input.
        let params = EncryptionParameters::new(Vec::new(), Vec::new());
        let _ = EncryptionState::derive(&params);
    }

    #[test]
    fn long_passwords_are_clamped() {
        let long = vec![b'x'; 1024];
        let params = EncryptionParameters::new(long, Vec::new());
        assert_eq!(params.user_password.len(), 127);
    }

    mod integration {
        use super::*;
        use crate::{Content, Pdf, Rect, Ref, Str, TextStr};

        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack.windows(needle.len()).any(|w| w == needle)
        }

        fn build_encrypted_pdf() -> Vec<u8> {
            let mut pdf = Pdf::new();
            // The /Encrypt dict must be registered BEFORE any object
            // whose strings or streams need to be encrypted.
            let encrypt_id = Ref::new(99);
            pdf.encrypt(
                encrypt_id,
                EncryptionParameters::new("alice", "bob")
                    .with_permissions(Permissions::PRINT | Permissions::COPY),
            );

            let catalog_id = Ref::new(1);
            let page_tree_id = Ref::new(2);
            let page_id = Ref::new(3);
            let content_id = Ref::new(4);
            let info_id = Ref::new(5);

            pdf.catalog(catalog_id).pages(page_tree_id);
            pdf.pages(page_tree_id).kids([page_id]).count(1);
            pdf.page(page_id)
                .parent(page_tree_id)
                .media_box(Rect::new(0.0, 0.0, 595.0, 842.0))
                .contents(content_id);

            let mut content = Content::new();
            content.begin_text();
            content.next_line(72.0, 720.0);
            content.show(Str(b"VERY SECRET CONTENT"));
            content.end_text();
            pdf.stream(content_id, &content.finish());

            // A document-info dict with a /Title string that should
            // be encrypted in the output.
            pdf.document_info(info_id).title(TextStr("Confidential Report"));

            pdf.finish()
        }

        #[test]
        fn encrypted_pdf_has_encrypt_trailer_entry() {
            let pdf = build_encrypted_pdf();
            assert!(
                contains(&pdf, b"/Encrypt 99 0 R"),
                "/Encrypt reference missing from trailer"
            );
        }

        #[test]
        fn encrypted_pdf_has_required_encrypt_dict_entries() {
            let pdf = build_encrypted_pdf();
            assert!(contains(&pdf, b"/Filter /Standard"));
            assert!(contains(&pdf, b"/V 5"));
            assert!(contains(&pdf, b"/R 6"));
            assert!(contains(&pdf, b"/Length 256"));
            assert!(contains(&pdf, b"/CFM /AESV3"));
            assert!(contains(&pdf, b"/StmF /StdCF"));
            assert!(contains(&pdf, b"/StrF /StdCF"));
        }

        #[test]
        fn encrypted_pdf_has_id_array_when_not_set() {
            let pdf = build_encrypted_pdf();
            assert!(
                contains(&pdf, b"/ID ["),
                "encrypted PDF must have a /ID array in the trailer"
            );
        }

        #[test]
        fn encrypted_pdf_hides_string_plaintext() {
            let pdf = build_encrypted_pdf();
            assert!(
                !contains(&pdf, b"Confidential Report"),
                "title literal leaked through encryption"
            );
            assert!(
                !contains(&pdf, b"VERY SECRET CONTENT"),
                "content stream plaintext leaked through encryption"
            );
        }

        #[test]
        fn unencrypted_pdf_keeps_plaintext() {
            // Sanity: a Pdf without `encrypt()` must not encrypt
            // anything; the test PDF below mirrors `build_encrypted_pdf`
            // verbatim, minus the encryption call.
            let mut pdf = Pdf::new();
            let catalog_id = Ref::new(1);
            let page_tree_id = Ref::new(2);
            let page_id = Ref::new(3);
            let content_id = Ref::new(4);
            let info_id = Ref::new(5);
            pdf.catalog(catalog_id).pages(page_tree_id);
            pdf.pages(page_tree_id).kids([page_id]).count(1);
            pdf.page(page_id)
                .parent(page_tree_id)
                .media_box(Rect::new(0.0, 0.0, 595.0, 842.0))
                .contents(content_id);
            let mut content = Content::new();
            content.begin_text();
            content.next_line(72.0, 720.0);
            content.show(Str(b"VERY SECRET CONTENT"));
            content.end_text();
            pdf.stream(content_id, &content.finish());
            pdf.document_info(info_id).title(TextStr("Confidential Report"));
            let pdf = pdf.finish();

            assert!(
                contains(&pdf, b"Confidential Report"),
                "plaintext title missing from unencrypted PDF"
            );
            assert!(
                contains(&pdf, b"VERY SECRET CONTENT"),
                "plaintext content missing from unencrypted PDF"
            );
            assert!(
                !contains(&pdf, b"/Encrypt "),
                "/Encrypt trailer entry present without encrypt() call"
            );
            assert!(
                !contains(&pdf, b"/Filter /Standard"),
                "/Encrypt dict written without encrypt() call"
            );
        }

        #[test]
        fn finish_with_xref_stream_does_not_encrypt_the_xref_body() {
            // ISO 32000-2 §7.5.8.2: "The cross-reference stream shall
            // not be encrypted..." (reinforced by the /StmF row of
            // Table 20 in §7.6.2). `finish_with_xref_stream` must
            // bracket the xref emission in an encryption bypass so the
            // body bytes stay in clear even under document encryption.
            //
            // Oracle: with the default (uncompressed) xref filter the
            // clear body is exactly `/Size * (W0 + W1 + W2)` bytes. An
            // encrypted body would instead be a 16-byte IV followed by
            // block-aligned AES-CBC ciphertext (plus a full PKCS#7 pad
            // block), so it can never equal that product. This oracle is
            // independent of the stream's own `/Length`, which tracks
            // whatever bytes were emitted and so is a circular check.
            let mut pdf = Pdf::new();
            pdf.encrypt(Ref::new(99), EncryptionParameters::new("u", "o"));
            pdf.catalog(Ref::new(1)).pages(Ref::new(2));
            pdf.pages(Ref::new(2)).count(0);
            let xref_id = Ref::new(50);
            let bytes = pdf.finish_with_xref_stream(xref_id);

            assert!(
                contains(&bytes, b"/Type /XRef"),
                "/Type /XRef marker missing from encrypted xref-stream PDF",
            );
            assert!(
                contains(&bytes, b"/Encrypt 99 0 R"),
                "/Encrypt trailer entry missing from xref-stream PDF",
            );

            // Locate the xref stream body (anchor on `"\nstream\n"`; the
            // leading `\n` rules out a false match inside `endstream`).
            let stream_marker = b"\nstream\n";
            let stream_idx = bytes
                .windows(stream_marker.len())
                .rposition(|w| w == stream_marker)
                .expect("xref stream `\\nstream\\n` boundary missing");
            let body_start = stream_idx + stream_marker.len();
            let body_end = body_start
                + bytes[body_start..]
                    .windows(b"\nendstream".len())
                    .position(|w| w == b"\nendstream")
                    .expect("`\\nendstream` terminator missing");
            let actual_body_len = body_end - body_start;

            // Independently derive the clear body size from the xref
            // dict's own /Size and /W (never from its /Length). The
            // default xref stream is uncompressed, so the clear body is
            // exactly /Size rows of (W0 + W1 + W2) bytes.
            let dict = &bytes[..stream_idx];
            let xref_dict = &dict[dict
                .windows(b"/Type /XRef".len())
                .rposition(|w| w == b"/Type /XRef")
                .expect("xref dict must declare /Type /XRef")..];
            assert!(
                !contains(xref_dict, b"/Filter"),
                "test assumes the default uncompressed xref stream",
            );
            let size = {
                let i = xref_dict
                    .windows(b"/Size ".len())
                    .position(|w| w == b"/Size ")
                    .expect("xref dict must declare /Size")
                    + b"/Size ".len();
                let end = xref_dict[i..]
                    .iter()
                    .position(|b| !b.is_ascii_digit())
                    .expect("/Size value must be terminated");
                std::str::from_utf8(&xref_dict[i..i + end])
                    .unwrap()
                    .parse::<usize>()
                    .unwrap()
            };
            let row_width: usize = {
                let open = xref_dict
                    .windows(b"/W [".len())
                    .position(|w| w == b"/W [")
                    .expect("xref dict must declare /W")
                    + b"/W [".len();
                let close =
                    open + xref_dict[open..].iter().position(|&b| b == b']').expect("]");
                std::str::from_utf8(&xref_dict[open..close])
                    .unwrap()
                    .split_whitespace()
                    .map(|s| s.parse::<usize>().unwrap())
                    .sum()
            };
            let expected_clear_len = size * row_width;

            assert_eq!(
                actual_body_len, expected_clear_len,
                "xref stream body is {actual_body_len} bytes but the clear \
                 table is {expected_clear_len} (= /Size {size} * row width \
                 {row_width}); the body is being encrypted, which ISO \
                 32000-2 §7.5.8.2 forbids",
            );
        }

        #[test]
        fn explicit_file_id_is_preserved() {
            let mut pdf = Pdf::new();
            pdf.set_file_id((b"OriginalId1".to_vec(), b"OriginalId2".to_vec()));
            pdf.encrypt(Ref::new(99), EncryptionParameters::new("u", "o"));
            pdf.catalog(Ref::new(1)).pages(Ref::new(2));
            pdf.pages(Ref::new(2)).count(0);
            let bytes = pdf.finish();
            // /ID strings must be transmitted in clear; the caller-
            // supplied bytes must appear verbatim.
            assert!(contains(&bytes, b"(OriginalId1)"));
            assert!(contains(&bytes, b"(OriginalId2)"));
        }
    }
}
