//! Regression guard for the `key_cmd` JSON contract: `x-hcl-lease-token`
//! must receive the `access_token` field, never the whole JSON line.

use vault_client::ipc::TokenOutput;

#[test]
fn token_output_is_one_flat_object_with_a_parseable_lease_token() {
    let output = TokenOutput {
        access_token: hcl_core::token::generate_lease_token(),
        expires_in: 3600,
    };
    let line = serde_json::to_string(&output).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();

    assert_eq!(parsed.as_object().unwrap().len(), 2, "one flat JSON object");
    assert!(!line.contains('\n'), "stdout carries exactly one line");

    let access = parsed["access_token"].as_str().unwrap();
    assert!(
        access.starts_with(hcl_core::token::LEASE_TOKEN_PREFIX),
        "access_token is the lease token, not the JSON wrapper"
    );
    assert_eq!(access.len(), 53, "prefix plus 43 base64url characters");
    assert_eq!(parsed["expires_in"], 3600);
}
