use std::sync::LazyLock;

use chrono::{TimeDelta, Utc};
use dashmap::DashMap;

use rocket::request::{FromRequest, Outcome, Request};

use crate::{
    CONFIG,
    api::ApiResult,
    auth,
    auth::{BasicJwtClaims, ClientIp},
    crypto,
    db::{
        DbConn,
        models::{SendAuthType, SendId, SendOTP},
    },
    error::{Error, ErrorKind},
    mail,
};

/// OTP comparisons per (Send, email). Without a limit a 6 digit code, valid for 5 minutes, can be guessed as fast
/// as the IP rate limits allow, and those can be spread over many addresses. Each attempt is counted *before* the
/// code is compared, so parallel requests can't all slip in while the count is still low.
/// Entries only exist for Sends with email verification and listed recipients, so this stays small.
static SEND_OTP_ATTEMPTS: LazyLock<DashMap<String, u8>> = LazyLock::new(DashMap::new);

fn send_otp_key(send_id: &SendId, email: &str) -> String {
    format!("{send_id}/{email}")
}

/// Reserves one comparison of the current code. Returns `None` once `limit` comparisons were used, the code then
/// has to be discarded, or `Some(true)` for the last allowed one, after which a wrong guess discards it.
fn reserve_send_otp_attempt(key: &str, limit: u8) -> Option<bool> {
    let limit = limit.max(1);
    let mut attempts = SEND_OTP_ATTEMPTS.entry(key.to_owned()).or_insert(0);
    *attempts = attempts.saturating_add(1);
    let attempt = *attempts;
    drop(attempts);
    // Only a newly mailed code or a successful verification resets the count. Resetting it when the code is burned
    // would let requests that already loaded the old code compare it again with a fresh count.
    (attempt <= limit).then_some(attempt == limit)
}

fn generate_send_access_claims(send_id: &SendId) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        iss: auth::JWT_SEND_ISSUER.to_string(),
        sub: format!("{send_id}"),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SendTokens {
    pub access_claims: BasicJwtClaims,
}

impl SendTokens {
    pub fn as_send_id(access_id: &str) -> Option<SendId> {
        data_encoding::BASE64URL_NOPAD
            .decode(access_id.as_bytes())
            .ok()
            .and_then(|uuid_vec| uuid::Uuid::from_slice(&uuid_vec).ok().map(|u| SendId::from(u.to_string())))
    }

    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "access_token": self.access_claims.token(),
            "expires_in": self.access_claims.expires_in(),
            "token_type": "Bearer",
            "scope": "api.send.access",
        })
    }

    fn expected_error(msg: &str, error_type: &str) -> ApiResult<Self> {
        let err = json!({
            "kind": "expected_server",
            "error": "invalid_request",
            "send_access_error_type": error_type,
        });

        Err(Error::new_msg(msg).with_kind(ErrorKind::Json(err)).silent())
    }

    fn invalid_error(msg: &str, error_type: &str, silent: bool) -> ApiResult<Self> {
        let err = json!({
            "kind": "expected_server",
            "error": "invalid_grant",
            "send_access_error_type": error_type,
        });

        Err(Error::new_msg(msg).with_kind(ErrorKind::Json(err)).with_code(404).with_silent(silent))
    }

    pub async fn generate_tokens(
        access_id: &str,
        password: Option<String>,
        email: Option<String>,
        otp: Option<String>,
        ip: &ClientIp,
        conn: &DbConn,
    ) -> ApiResult<Self> {
        let Some(send_id) = Self::as_send_id(access_id) else {
            return Self::invalid_error(
                &format!("Can't convert {}", access_id.escape_debug()),
                "send_id_invalid",
                false,
            );
        };

        let Some((send, o_otp)) = SendOTP::find_with_send(&send_id, email.as_ref(), conn).await else {
            return Self::invalid_error(&format!("Can't find {send_id}"), "send_id_invalid", false);
        };

        if let Some(max_access_count) = send.max_access_count
            && send.access_count >= max_access_count
        {
            return Self::invalid_error(&format!("Send {send_id}, max access reached"), "send_id_invalid", true);
        }

        if !send.is_accessible() {
            return Self::invalid_error(&format!("Send {send_id}, not accessible"), "send_id_invalid", true);
        }

        // Without a list, a Send with email verification would be open to everyone with the link
        if send.auth_type == SendAuthType::Email as i32 && send.emails.is_none() {
            return Self::invalid_error(
                &format!("Send {send_id}, email verification without any emails"),
                "send_id_invalid",
                false,
            );
        }

        if !CONFIG.mail_enabled() && send.emails.is_some() {
            return Self::invalid_error(
                &format!("Send {send_id}, email disabled but require verification"),
                "send_id_invalid",
                false,
            );
        }

        if let Some(mut split) = send.emails.as_ref().map(|s| s.split(',')) {
            let now = Utc::now().naive_utc();
            match email.map(|e| e.trim().to_lowercase()) {
                Some(e) if split.any(|s| s.trim() == e) => {
                    if let Some(code) = otp {
                        if let Some(db_otp) = o_otp {
                            let key = send_otp_key(&send_id, &e);
                            let Some(last_attempt) = reserve_send_otp_attempt(&key, CONFIG.email_attempts_limit())
                            else {
                                warn!("Send {send_id}, too many email OTP attempts from {}, code discarded", ip.ip);
                                db_otp.delete(conn).await?;
                                return Self::expected_error("Email OTP required", "email_and_otp_required");
                            };
                            if crypto::ct_eq(&code, &db_otp.code) && now < db_otp.expiration_date {
                                SEND_OTP_ATTEMPTS.remove(&key);
                                db_otp.delete(conn).await?;
                            } else {
                                // Burn the code after `EMAIL_ATTEMPTS_LIMIT` wrong guesses, a new one has to be mailed
                                if last_attempt {
                                    warn!(
                                        "Send {send_id}, too many wrong email OTP attempts from {}, code discarded",
                                        ip.ip
                                    );
                                    db_otp.delete(conn).await?;
                                }
                                return Self::expected_error("Email OTP required", "email_and_otp_required");
                            }
                        } else {
                            return Self::invalid_error(&format!("Send {send_id}, disabled"), "send_id_invalid", true);
                        }
                    } else {
                        if let Some(db_otp) = o_otp
                            && now + TimeDelta::try_minutes(1).unwrap() < db_otp.expiration_date
                        {
                            // Code is still valid for a minute do nothing
                        } else {
                            // SEND OTP CODE
                            let code = crypto::generate_email_token(CONFIG.email_token_size());
                            let send_otp = SendOTP::new(send_id.clone(), &e, code.clone());
                            send_otp.save(conn).await?;
                            SEND_OTP_ATTEMPTS.remove(&send_otp_key(&send_id, &e));
                            if let Err(e) = mail::send_sends_otp(&e, &code).await {
                                drop(send_otp.delete(conn).await);
                                Err(e)?;
                            }
                        }
                        return Self::expected_error("Email OTP required", "email_and_otp_required");
                    }
                }
                Some(_) => return Self::expected_error("Email OTP required", "email_and_otp_required"),
                None => return Self::expected_error("Email validation required", "email_required"),
            }
        }

        if send.password_hash.is_some() {
            match password {
                Some(ref p) if send.check_password(p) => { /* Nothing to do here */ }
                Some(_) => {
                    return Self::invalid_error(
                        &format!("Send {send_id}, Invalid password from {}", ip.ip),
                        "password_hash_b64_invalid",
                        false,
                    );
                }
                None => return Self::expected_error("Password required", "password_hash_b64_required"),
            }
        }

        Ok(Self {
            access_claims: generate_send_access_claims(&send_id),
        })
    }
}

pub struct SendHeaders {
    pub send_id: SendId,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SendHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        // Require a well-formed Bearer authorization header before validating the JWT.
        let Some(access_token) = headers.get_one("Authorization").and_then(auth::parse_bearer) else {
            err_handler!("No valid Bearer access token provided")
        };

        // Check JWT token is valid and get send_id
        let Ok(claims) = auth::decode_send(access_token) else {
            err_handler!("Invalid claim")
        };

        Outcome::Success(Self {
            send_id: claims.sub.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{SEND_OTP_ATTEMPTS, reserve_send_otp_attempt};
    use crate::auth::parse_bearer as parse_send_bearer;

    #[test]
    fn accepts_standard_bearer_header() {
        assert_eq!(parse_send_bearer("Bearer signed.jwt.token"), Some("signed.jwt.token"));
        assert_eq!(parse_send_bearer("bearer signed.jwt.token"), Some("signed.jwt.token"));
        assert_eq!(parse_send_bearer("BEARER signed.jwt.token"), Some("signed.jwt.token"));
        assert_eq!(parse_send_bearer("Bearer  signed.jwt.token"), Some("signed.jwt.token"));
        assert_eq!(parse_send_bearer("Bearer    signed.jwt.token"), Some("signed.jwt.token"));
    }

    #[test]
    fn rejects_missing_or_ambiguous_bearer_credentials() {
        for header in [
            "",
            "signed.jwt.token",
            "Basic signed.jwt.token",
            "Basic Bearer signed.jwt.token",
            "Bearer",
            "Bearer ",
            "Bearer signed.jwt.token ",
            "Bearer \tsigned.jwt.token",
            "Bearer signed.jwt.token trailing",
            "Bearer signed.jwt.token\n",
            "Bearer signed.jwt.token\t",
        ] {
            assert_eq!(parse_send_bearer(header), None, "unexpectedly accepted {header:?}");
        }
    }

    #[test]
    fn send_otp_allows_exactly_the_limit_of_comparisons() {
        let key = "test-send/recipient@example.com".to_owned();
        assert_eq!(reserve_send_otp_attempt(&key, 3), Some(false));
        assert_eq!(reserve_send_otp_attempt(&key, 3), Some(false));
        assert_eq!(reserve_send_otp_attempt(&key, 3), Some(true));
        assert_eq!(reserve_send_otp_attempt(&key, 3), None);
        // Stays used up until a new code is mailed, which resets the count
        assert_eq!(reserve_send_otp_attempt(&key, 3), None);
        SEND_OTP_ATTEMPTS.remove(&key);
        assert_eq!(reserve_send_otp_attempt(&key, 3), Some(false));
        SEND_OTP_ATTEMPTS.remove(&key);
    }

    #[test]
    fn send_otp_parallel_attempts_are_bounded() {
        let key = "test-send/parallel@example.com".to_owned();
        let allowed = std::thread::scope(|scope| {
            #[expect(clippy::needless_collect, reason = "all threads have to be spawned before the first join")]
            let handles: Vec<_> = (0..64).map(|_| scope.spawn(|| reserve_send_otp_attempt(&key, 3))).collect();
            handles.into_iter().filter_map(|h| h.join().unwrap()).count()
        });
        assert_eq!(allowed, 3);
        SEND_OTP_ATTEMPTS.remove(&key);
    }

    #[test]
    fn send_otp_limit_zero_still_allows_one_comparison() {
        let key = "test-send/zero@example.com".to_owned();
        assert_eq!(reserve_send_otp_attempt(&key, 0), Some(true));
        assert_eq!(reserve_send_otp_attempt(&key, 0), None);
    }
}
