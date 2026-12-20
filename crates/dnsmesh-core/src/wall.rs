//! Signed public wall posts.
//!
//! A wall post is a short public text signed by the author's Ed25519 key. The signature is
//! checked against the key embedded in the post; whether that key belongs to `username@zone`
//! is a separate check the caller makes against the author's identity record. Byte-compatible
//! with the node's `dmp/core/wall.py`.
//!
//! ```text
//! v=dmp1;t=wall;d=<b64(body || sig)>
//!
//! body (integers big-endian):
//!     MAGIC(7) || post_id(16) || ts u64(8)
//!     || ulen u8 || username utf-8
//!     || zlen u8 || zone utf-8
//!     || ed25519_spk(32) || tlen u16 || text utf-8
//! ```

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use crate::crypto::{DmpCrypto, ED25519_KEY_LEN, ED25519_SIG_LEN};
use crate::identity::identity_domain;

/// TXT prefix that tags a wall post.
pub const RECORD_PREFIX: &str = "v=dmp1;t=wall;d=";
/// Magic bytes opening every body.
pub const MAGIC: &[u8; 7] = b"DMPWL01";
/// Wire-level ceiling in characters; a node's policy limit is lower.
pub const MAX_CHARS_HARD: usize = 1000;

const POST_ID_LEN: usize = 16;
const TS_LEN: usize = 8;
const MAX_TEXT_BYTES: usize = MAX_CHARS_HARD * 4;

/// Errors from encoding or decoding a wall post body.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WallError {
    #[error("username must be 1..255 utf-8 bytes")]
    BadUsername,
    #[error("zone must be 1..255 utf-8 bytes")]
    BadZone,
    #[error("text too long")]
    TextTooLong,
    #[error("wrong magic")]
    WrongMagic,
    #[error("body runs past the end")]
    Truncated,
    #[error("field is not valid utf-8")]
    InvalidUtf8,
    #[error("trailing bytes")]
    TrailingBytes,
}

/// A wall post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WallPost {
    pub post_id: [u8; POST_ID_LEN],
    pub ts: u64,
    pub username: String,
    pub zone: String,
    pub ed25519_spk: [u8; ED25519_KEY_LEN],
    pub text: String,
}

/// Whether `s` matches the wall username rule `[a-z0-9][a-z0-9._-]{0,63}` in full.
///
/// The node applies this at admission, not in the codec; the codec here does not check it.
#[must_use]
pub fn is_wall_username(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    let first = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    first(b[0])
        && b[1..]
            .iter()
            .all(|&c| first(c) || matches!(c, b'.' | b'_' | b'-'))
}

fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], WallError> {
    let end = pos
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or(WallError::Truncated)?;
    let chunk = &b[*pos..end];
    *pos = end;
    Ok(chunk)
}

impl WallPost {
    /// Serialize the signed body.
    pub fn to_body_bytes(&self) -> Result<Vec<u8>, WallError> {
        let name = self.username.as_bytes();
        let zone = self.zone.as_bytes();
        let text = self.text.as_bytes();
        if name.is_empty() || name.len() > 255 {
            return Err(WallError::BadUsername);
        }
        if zone.is_empty() || zone.len() > 255 {
            return Err(WallError::BadZone);
        }
        if text.len() > MAX_TEXT_BYTES || self.text.chars().count() > MAX_CHARS_HARD {
            return Err(WallError::TextTooLong);
        }
        let mut out = Vec::with_capacity(
            MAGIC.len()
                + POST_ID_LEN
                + TS_LEN
                + 2
                + name.len()
                + zone.len()
                + ED25519_KEY_LEN
                + 2
                + text.len(),
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.post_id);
        out.extend_from_slice(&self.ts.to_be_bytes());
        out.push(u8::try_from(name.len()).map_err(|_| WallError::BadUsername)?);
        out.extend_from_slice(name);
        out.push(u8::try_from(zone.len()).map_err(|_| WallError::BadZone)?);
        out.extend_from_slice(zone);
        out.extend_from_slice(&self.ed25519_spk);
        out.extend_from_slice(
            &u16::try_from(text.len())
                .map_err(|_| WallError::TextTooLong)?
                .to_be_bytes(),
        );
        out.extend_from_slice(text);
        Ok(out)
    }

    /// Parse a body; rejects trailing bytes and text over [`MAX_CHARS_HARD`] characters.
    pub fn from_body_bytes(b: &[u8]) -> Result<Self, WallError> {
        if !b.starts_with(MAGIC) {
            return Err(WallError::WrongMagic);
        }
        let mut pos = MAGIC.len();
        let mut post_id = [0u8; POST_ID_LEN];
        post_id.copy_from_slice(take(b, &mut pos, POST_ID_LEN)?);
        let mut ts_bytes = [0u8; TS_LEN];
        ts_bytes.copy_from_slice(take(b, &mut pos, TS_LEN)?);
        let ulen = usize::from(take(b, &mut pos, 1)?[0]);
        let username = std::str::from_utf8(take(b, &mut pos, ulen)?)
            .map_err(|_| WallError::InvalidUtf8)?
            .to_owned();
        let zlen = usize::from(take(b, &mut pos, 1)?[0]);
        let zone = std::str::from_utf8(take(b, &mut pos, zlen)?)
            .map_err(|_| WallError::InvalidUtf8)?
            .to_owned();
        let mut ed25519_spk = [0u8; ED25519_KEY_LEN];
        ed25519_spk.copy_from_slice(take(b, &mut pos, ED25519_KEY_LEN)?);
        let tlen_bytes = take(b, &mut pos, 2)?;
        let tlen = usize::from(u16::from_be_bytes([tlen_bytes[0], tlen_bytes[1]]));
        if tlen > MAX_TEXT_BYTES {
            return Err(WallError::TextTooLong);
        }
        let text = std::str::from_utf8(take(b, &mut pos, tlen)?)
            .map_err(|_| WallError::InvalidUtf8)?
            .to_owned();
        if text.chars().count() > MAX_CHARS_HARD {
            return Err(WallError::TextTooLong);
        }
        if pos != b.len() {
            return Err(WallError::TrailingBytes);
        }
        Ok(Self {
            post_id,
            ts: u64::from_be_bytes(ts_bytes),
            username,
            zone,
            ed25519_spk,
            text,
        })
    }

    /// Sign the body with `crypto` and return the wire-format TXT value.
    pub fn sign(&self, crypto: &DmpCrypto) -> Result<String, WallError> {
        let body = self.to_body_bytes()?;
        let signature = crypto.sign_data(&body);
        let mut wire = body;
        wire.extend_from_slice(&signature);
        Ok(format!("{RECORD_PREFIX}{}", BASE64_STANDARD.encode(&wire)))
    }

    /// Parse a wall TXT value; `None` on malformed input or a bad signature.
    ///
    /// The signature is checked against the embedded `ed25519_spk` only. Base64 is decoded
    /// strictly: excess `=` padding is rejected too (the node never produces it).
    #[must_use]
    pub fn parse_and_verify(wire: &str) -> Option<Self> {
        let payload = wire.strip_prefix(RECORD_PREFIX)?;
        let raw = BASE64_STANDARD.decode(payload).ok()?;
        if raw.len() < ED25519_SIG_LEN + 1 {
            return None;
        }
        let (body, signature) = raw.split_at(raw.len() - ED25519_SIG_LEN);
        let post = Self::from_body_bytes(body).ok()?;
        if !DmpCrypto::verify_signature(body, signature, &post.ed25519_spk) {
            return None;
        }
        Some(post)
    }

    #[must_use]
    pub fn post_id_hex(&self) -> String {
        hex::encode(self.post_id)
    }
}

/// DNS name of an author's wall RRset.
#[must_use]
pub fn wall_rrset_name(username: &str, zone: &str) -> String {
    format!("wall.{}", identity_domain(username, zone))
}

/// Why a candidate post text is unacceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallTextProblem {
    Empty,
    TooLong,
    ControlChars,
}

/// Python `str.isspace` semantics: Unicode White_Space plus U+001C..U+001F.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Check post text. Length counts characters (code points), not bytes; newline is the only
/// control character allowed.
#[must_use]
pub fn wall_text_problem(text: &str, max_chars: usize) -> Option<WallTextProblem> {
    if text.chars().all(py_space) {
        return Some(WallTextProblem::Empty);
    }
    if text.chars().count() > max_chars {
        return Some(WallTextProblem::TooLong);
    }
    if text.chars().any(|c| c != '\n' && c.is_control()) {
        return Some(WallTextProblem::ControlChars);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto() -> DmpCrypto {
        DmpCrypto::from_private_bytes(&[0x11; 32]).unwrap()
    }

    fn post(text: &str) -> WallPost {
        WallPost {
            post_id: [7; 16],
            ts: 1_766_188_800,
            username: "alice".into(),
            zone: "example.com".into(),
            ed25519_spk: crypto().signing_public_key_bytes(),
            text: text.into(),
        }
    }

    #[test]
    fn round_trip() {
        let p = post("héllo wall 😀");
        let wire = p.sign(&crypto()).unwrap();
        assert!(wire.starts_with(RECORD_PREFIX));
        assert_eq!(WallPost::parse_and_verify(&wire), Some(p.clone()));
        assert_eq!(p.post_id_hex(), "07".repeat(16));
    }

    #[test]
    fn tampered_text_fails() {
        let wire = post("hello").sign(&crypto()).unwrap();
        let raw = BASE64_STANDARD
            .decode(&wire[RECORD_PREFIX.len()..])
            .unwrap();
        let mut bad = raw.clone();
        let i = bad.len() - ED25519_SIG_LEN - 1;
        bad[i] ^= 1;
        let tampered = format!("{RECORD_PREFIX}{}", BASE64_STANDARD.encode(bad));
        assert!(WallPost::parse_and_verify(&tampered).is_none());
        assert!(WallPost::parse_and_verify(&wire).is_some());
    }

    #[test]
    fn wrong_prefix_none() {
        let wire = post("hello").sign(&crypto()).unwrap();
        let other = wire.replace("t=wall", "t=mall");
        assert!(WallPost::parse_and_verify(&other).is_none());
        assert!(WallPost::parse_and_verify("garbage").is_none());
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut body = post("hello").to_body_bytes().unwrap();
        body.push(0);
        assert!(WallPost::from_body_bytes(&body).is_err());
        // signed trailing bytes must also not parse
        let c = crypto();
        let sig = c.sign_data(&body);
        let mut raw = body;
        raw.extend_from_slice(&sig);
        let wire = format!("{RECORD_PREFIX}{}", BASE64_STANDARD.encode(raw));
        assert!(WallPost::parse_and_verify(&wire).is_none());
    }

    #[test]
    fn text_problem_counts_chars() {
        let ok = "é".repeat(280);
        let long = "é".repeat(281);
        assert_eq!(wall_text_problem(&ok, 280), None);
        assert_eq!(
            wall_text_problem(&long, 280),
            Some(WallTextProblem::TooLong)
        );
        let emoji = "😀".repeat(280);
        assert_eq!(wall_text_problem(&emoji, 280), None);
        assert_eq!(
            wall_text_problem(&"😀".repeat(281), 280),
            Some(WallTextProblem::TooLong)
        );
        assert_eq!(
            wall_text_problem("  \n ", 280),
            Some(WallTextProblem::Empty)
        );
        assert_eq!(
            wall_text_problem("\u{1c}", 280),
            Some(WallTextProblem::Empty)
        );
        assert_eq!(
            wall_text_problem("a\u{1c}b", 280),
            Some(WallTextProblem::ControlChars)
        );
        assert_eq!(wall_text_problem("a\nb", 280), None);
        assert_eq!(
            wall_text_problem("a\u{7}b", 280),
            Some(WallTextProblem::ControlChars)
        );
        assert_eq!(
            wall_text_problem("a\tb", 280),
            Some(WallTextProblem::ControlChars)
        );
    }

    #[test]
    fn hard_char_cap_on_serialize_and_parse() {
        assert!(post(&"a".repeat(1000)).to_body_bytes().is_ok());
        assert!(post(&"a".repeat(1001)).to_body_bytes().is_err());
        // hand-built body with 1001 chars (within the byte ceiling)
        let mut body = post("a").to_body_bytes().unwrap();
        let n = body.len();
        body.truncate(n - 3);
        body.extend_from_slice(&1001u16.to_be_bytes());
        body.extend_from_slice("a".repeat(1001).as_bytes());
        assert!(WallPost::from_body_bytes(&body).is_err());
    }

    #[test]
    fn name_length_bounds() {
        let mut p = post("x");
        p.username = String::new();
        assert!(p.to_body_bytes().is_err());
        p.username = "a".repeat(256);
        assert!(p.to_body_bytes().is_err());
        p.username = "a".repeat(255);
        assert!(p.to_body_bytes().is_ok());
        p.zone = String::new();
        assert!(p.to_body_bytes().is_err());
    }

    #[test]
    fn codec_does_not_apply_username_rule() {
        let mut p = post("x");
        p.username = "Alice!".into();
        let wire = p.sign(&crypto()).unwrap();
        assert_eq!(WallPost::parse_and_verify(&wire), Some(p));
    }

    #[test]
    fn username_rule() {
        for ok in ["a", "alice", "a.b_c-d", "0abc", &"a".repeat(64)] {
            assert!(is_wall_username(ok), "{ok}");
        }
        for bad in ["", "Alice", ".a", "-a", "a b", "a\n", "é", &"a".repeat(65)] {
            assert!(!is_wall_username(bad), "{bad:?}");
        }
    }

    fn raw_wire(body: &[u8], signer: &DmpCrypto) -> String {
        let sig = signer.sign_data(body);
        let mut raw = body.to_vec();
        raw.extend_from_slice(&sig);
        format!("{RECORD_PREFIX}{}", BASE64_STANDARD.encode(raw))
    }

    #[test]
    fn body_signed_by_a_key_other_than_the_embedded_one_is_none() {
        let body = post("hello").to_body_bytes().unwrap();
        let other = DmpCrypto::from_private_bytes(&[0x22; 32]).unwrap();
        assert!(WallPost::parse_and_verify(&raw_wire(&body, &other)).is_none());
        assert!(WallPost::parse_and_verify(&raw_wire(&body, &crypto())).is_some());
    }

    #[test]
    fn wrong_magic_is_none() {
        let mut body = post("hello").to_body_bytes().unwrap();
        body[0] ^= 1;
        assert_eq!(WallPost::from_body_bytes(&body), Err(WallError::WrongMagic));
        assert!(WallPost::parse_and_verify(&raw_wire(&body, &crypto())).is_none());
    }

    #[test]
    fn truncated_body_is_none() {
        let body = post("hello").to_body_bytes().unwrap();
        for cut in [1, 5, body.len() - 1] {
            let short = &body[..body.len() - cut];
            assert!(WallPost::from_body_bytes(short).is_err(), "cut {cut}");
            assert!(
                WallPost::parse_and_verify(&raw_wire(short, &crypto())).is_none(),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn invalid_utf8_text_is_none() {
        let mut body = post("hello").to_body_bytes().unwrap();
        let n = body.len();
        body[n - 1] = 0xff;
        assert_eq!(
            WallPost::from_body_bytes(&body),
            Err(WallError::InvalidUtf8)
        );
        assert!(WallPost::parse_and_verify(&raw_wire(&body, &crypto())).is_none());
    }

    #[test]
    fn zone_length_bounds() {
        let mut p = post("x");
        p.zone = "z".repeat(255);
        assert!(p.to_body_bytes().is_ok());
        p.zone = "z".repeat(256);
        assert_eq!(p.to_body_bytes(), Err(WallError::BadZone));
    }

    #[test]
    fn rrset_name_is_wall_over_identity_domain() {
        assert_eq!(
            wall_rrset_name("alice", "mesh.example.com."),
            format!("wall.{}", identity_domain("alice", "mesh.example.com."))
        );
    }
}
