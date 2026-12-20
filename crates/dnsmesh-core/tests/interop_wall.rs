//! Interop vector test for wall posts: the node's wire must verify here, and re-signing the
//! recorded inputs from the recorded seed must reproduce it byte for byte.

use dnsmesh_core::crypto::DmpCrypto;
use dnsmesh_core::wall::WallPost;
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("../tests/interop/vectors/wall_v1.json");

#[derive(Deserialize)]
struct PostIn {
    post_id_hex: String,
    ts: u64,
    username: String,
    zone: String,
    text: String,
}

#[derive(Deserialize)]
struct Vector {
    seed_hex: String,
    post: PostIn,
    wire: String,
}

#[test]
fn wall_vector_parses_verifies_and_resigns_identically() {
    let v: Vector = serde_json::from_str(VECTORS_JSON).unwrap();
    let seed = hex::decode(&v.seed_hex).unwrap();
    let crypto = DmpCrypto::from_private_bytes(&seed).unwrap();

    let parsed = WallPost::parse_and_verify(&v.wire).expect("vector wire must verify");
    assert_eq!(parsed.post_id_hex(), v.post.post_id_hex);
    assert_eq!(parsed.ts, v.post.ts);
    assert_eq!(parsed.username, v.post.username);
    assert_eq!(parsed.zone, v.post.zone);
    assert_eq!(parsed.text, v.post.text);
    assert_eq!(parsed.ed25519_spk, crypto.signing_public_key_bytes());

    let post_id: [u8; 16] = hex::decode(&v.post.post_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let rebuilt = WallPost {
        post_id,
        ts: v.post.ts,
        username: v.post.username.clone(),
        zone: v.post.zone.clone(),
        ed25519_spk: crypto.signing_public_key_bytes(),
        text: v.post.text.clone(),
    };
    assert_eq!(rebuilt.sign(&crypto).unwrap(), v.wire);
}
