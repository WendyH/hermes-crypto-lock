//! One-time enrollment.
//!
//! `hcl server client add --pending` seals the freshly minted client token in
//! `<state_dir>/enroll/<sha256(secret)>.vault` and prints an `hcl://enroll/…`
//! code. The device posts the secret here once; the server returns the token and
//! deletes the record. The secret is 256 bits, so guessing it is not practical;
//! there is no per-IP limiter on this route for that reason.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hcl_core::ids::{ClientId, SessionId};
use hcl_core::vault::decrypt_vault;
use hcl_core::wire::ErrorCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, RequestContext};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct EnrollRequest {
    pub secret: String,
}

#[derive(Serialize)]
pub struct EnrollResponse {
    pub client_id: String,
    pub token: String,
    pub client: ClientInfo,
}

#[derive(Serialize)]
pub struct ClientInfo {
    pub id: String,
    pub label: String,
}

#[derive(Deserialize, Serialize)]
struct PendingMeta {
    client_id: String,
    #[serde(default)]
    label: String,
    expires_at: DateTime<Utc>,
}

pub async fn redeem(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    Json(request): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, ApiError> {
    if request.secret.len() < 32 || request.secret.len() > 128 {
        return Err(invalid(&ctx));
    }
    let key = hcl_core::base64url::encode(&Sha256::digest(request.secret.as_bytes()));
    let directory = enroll_dir(&state);
    let meta_path = directory.join(format!("{key}.json"));
    let vault_path = directory.join(format!("{key}.vault"));

    let meta_bytes = match std::fs::read(&meta_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(invalid(&ctx)),
        Err(err) => {
            tracing::error!(error = %err, "cannot read the enrollment record");
            return Err(ApiError::internal(&ctx));
        }
    };
    let meta: PendingMeta = match serde_json::from_slice(&meta_bytes) {
        Ok(meta) => meta,
        Err(err) => {
            tracing::error!(error = %err, "cannot parse the enrollment record");
            return Err(ApiError::internal(&ctx));
        }
    };
    if meta.expires_at < Utc::now() {
        let _ = std::fs::remove_file(&meta_path);
        let _ = std::fs::remove_file(&vault_path);
        return Err(ApiError::new(
            &ctx,
            StatusCode::GONE,
            ErrorCode::EnrollmentExpired,
            "enrollment code has expired",
        ));
    }
    let Ok(client_id) = ClientId::parse(meta.client_id.clone()) else {
        tracing::error!(client = %meta.client_id, "enrollment record has an invalid client id");
        return Err(ApiError::internal(&ctx));
    };

    // Claim the vault first: rename is atomic, so a concurrent redemption loses
    // and gets the same "unknown code" answer as a wrong secret.
    let claimed = directory.join(format!("{key}.used-{}", SessionId::generate().encode()));
    if std::fs::rename(&vault_path, &claimed).is_err() {
        return Err(invalid(&ctx));
    }
    let bytes = match std::fs::read(&claimed) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(error = %err, "cannot read the claimed enrollment vault");
            let _ = std::fs::remove_file(&claimed);
            return Err(ApiError::internal(&ctx));
        }
    };
    let plaintext = match decrypt_vault(state.master_key(), &client_id, &bytes) {
        Ok((_header, plaintext)) => plaintext,
        Err(err) => {
            tracing::error!(error = %err, "cannot decrypt the enrollment vault");
            let _ = std::fs::remove_file(&claimed);
            let _ = std::fs::remove_file(&meta_path);
            return Err(ApiError::internal(&ctx));
        }
    };
    let Some(token) = plaintext.direct_secrets.get("token").cloned() else {
        tracing::error!(client = %client_id, "enrollment vault has no token");
        let _ = std::fs::remove_file(&claimed);
        let _ = std::fs::remove_file(&meta_path);
        return Err(ApiError::internal(&ctx));
    };
    let _ = std::fs::remove_file(&claimed);
    let _ = std::fs::remove_file(&meta_path);
    tracing::info!(client = %client_id, "client enrolled");

    Ok(Json(EnrollResponse {
        client_id: client_id.as_str().to_string(),
        token,
        client: ClientInfo {
            id: client_id.as_str().to_string(),
            label: meta.label,
        },
    }))
}

fn enroll_dir(state: &AppState) -> PathBuf {
    state
        .config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("enroll")
}

fn invalid(ctx: &RequestContext) -> ApiError {
    ApiError::new(
        ctx,
        StatusCode::UNAUTHORIZED,
        ErrorCode::InvalidEnrollment,
        "unknown or already used enrollment code",
    )
}
