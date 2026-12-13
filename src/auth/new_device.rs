//! New device verification, Bitwarden's "New Device Login Protection": a password login of an account without
//! two-step login, from a device that never logged in to it, has to be confirmed with a code sent to the account
//! email. A leaked master password alone is then no longer enough to open the vault on another machine.
//!
//! Protocol of the official clients: without a code the token endpoint answers `device_error` /
//! "new device verification required" and mails a code, the client asks for it and repeats the login with the form
//! field `newDeviceOtp`. `POST /accounts/resend-new-device-otp` mails a new one.

use std::sync::LazyLock;

use chrono::{TimeDelta, Utc};
use dashmap::DashMap;
use serde_json::json;

use crate::{
    CONFIG,
    api::EmptyResult,
    auth::ClientIp,
    crypto,
    db::{
        DbConn,
        models::{Device, DeviceId, EventType, TwoFactor, TwoFactorType, User, UserId},
    },
    error::{Error, ErrorEvent},
    mail,
};

/// A code is mailed again for a new login attempt at most this often, so retries can't flood the inbox.
const RESEND_AFTER_SECS: i64 = 60;

/// Accounts younger than this are not asked, as at Bitwarden: a new account has no known devices yet.
const MIN_ACCOUNT_AGE_HOURS: i64 = 24;

struct PendingCode {
    code: String,
    device_id: DeviceId,
    device_name: String,
    sent_at: i64,
    expires_at: i64,
    attempts: u8,
}

/// One pending code per account. Kept in memory: after a restart the client simply asks for a new code.
static PENDING: LazyLock<DashMap<UserId, PendingCode>> = LazyLock::new(DashMap::new);

/// Whether a password login of `user` from `device_id` has to be confirmed with an emailed code.
pub async fn is_required(user: &User, device_id: &DeviceId, conn: &DbConn) -> bool {
    if !CONFIG.new_device_verification() || !CONFIG.mail_enabled() {
        return false;
    }
    if Utc::now().naive_utc() - user.created_at < TimeDelta::hours(MIN_ACCOUNT_AGE_HOURS) {
        return false;
    }
    if Device::find_by_uuid_and_user(device_id, &user.uuid, conn).await.is_some() {
        return false;
    }
    // Any two-step login method replaces this check, as at Bitwarden
    !TwoFactor::find_by_user(&user.uuid, conn)
        .await
        .iter()
        .any(|tf| tf.enabled && tf.atype != TwoFactorType::Remember as i32)
}

/// Checks `otp`, or mails a code when the client didn't send one. `Err` means the login must not continue.
pub async fn verify(
    user: &User,
    device_id: &DeviceId,
    device_name: &str,
    otp: Option<&str>,
    ip: &ClientIp,
) -> EmptyResult {
    let Some(otp) = otp else {
        if let Err(e) = send_code(user, device_id, device_name, ip).await {
            error!("Failed to send the new device verification code to user {}: {e:#?}", user.uuid);
        }
        return Err(device_error(
            "New device verification required",
            "new device verification required",
            format!("IP: {}. Username: {}. New device verification required.", ip.ip, user.email.escape_debug()),
            None,
        ));
    };

    // Counts against the per account limit shared with the other emailed and TOTP codes
    crate::ratelimit::check_limit_two_factor_user(&user.uuid)?;

    if check_code(&user.uuid, device_id, otp.trim(), CONFIG.email_attempts_limit(), Utc::now().timestamp()) {
        PENDING.remove(&user.uuid);
        return Ok(());
    }
    Err(device_error(
        "Invalid New Device OTP",
        "invalid new device otp",
        format!("IP: {}. Username: {}. Invalid new device verification code.", ip.ip, user.email.escape_debug()),
        Some(EventType::UserFailedLogIn2fa),
    ))
}

/// Mails a new code for the device of the pending login, for `POST /accounts/resend-new-device-otp`.
/// Without a pending login there is nothing to resend: the next login attempt mails a code.
pub async fn resend(user: &User, ip: &ClientIp) {
    let pending = PENDING.get(&user.uuid).map(|p| (p.device_id.clone(), p.device_name.clone()));
    if let Some((device_id, device_name)) = pending
        && let Err(e) = send_code(user, &device_id, &device_name, ip).await
    {
        error!("Failed to resend the new device verification code to user {}: {e:#?}", user.uuid);
    }
}

async fn send_code(user: &User, device_id: &DeviceId, device_name: &str, ip: &ClientIp) -> EmptyResult {
    let now = Utc::now().timestamp();
    if let Some(pending) = PENDING.get(&user.uuid)
        && &pending.device_id == device_id
        && pending.expires_at > now
        && now - pending.sent_at < RESEND_AFTER_SECS
    {
        return Ok(());
    }
    let code = crypto::generate_email_token(CONFIG.email_token_size());
    PENDING.insert(
        user.uuid.clone(),
        PendingCode {
            code: code.clone(),
            device_id: device_id.clone(),
            device_name: device_name.to_owned(),
            sent_at: now,
            expires_at: now + i64::from(CONFIG.email_expiration_time()),
            attempts: 0,
        },
    );
    mail::send_new_device_verification(&user.email, &code, device_name, &ip.ip.to_string()).await
}

/// The code has to be for this device and still valid. Each attempt is counted before the comparison, under the
/// entry's lock, so parallel guesses can't all slip in. A code that used up `limit` attempts stays unusable until a
/// new one is mailed.
fn check_code(user_id: &UserId, device_id: &DeviceId, otp: &str, limit: u8, now: i64) -> bool {
    let Some(mut pending) = PENDING.get_mut(user_id) else {
        return false;
    };
    if &pending.device_id != device_id || pending.expires_at <= now {
        return false;
    }
    pending.attempts = pending.attempts.saturating_add(1);
    if pending.attempts > limit.max(1) {
        return false;
    }
    crypto::ct_eq(&pending.code, otp)
}

fn device_error(description: &str, message: &str, log: String, event: Option<EventType>) -> Error {
    let error = Error::from((
        log,
        json!({
            "error": "device_error",
            "error_description": description,
            "ErrorModel": { "Message": message, "Object": "error" },
        }),
    ));
    match event {
        Some(event) => error.with_event(ErrorEvent {
            event,
        }),
        None => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(user: &str, device: &str, code: &str, expires_at: i64) -> (UserId, DeviceId) {
        let user_id = UserId::from(user.to_owned());
        let device_id = DeviceId::from(device.to_owned());
        PENDING.insert(
            user_id.clone(),
            PendingCode {
                code: code.to_owned(),
                device_id: device_id.clone(),
                device_name: "test".to_owned(),
                sent_at: 0,
                expires_at,
                attempts: 0,
            },
        );
        (user_id, device_id)
    }

    #[test]
    fn code_is_bound_to_device_and_lifetime() {
        let (user, device) = pending("nd-user-1", "nd-device-1", "123456", 100);
        assert!(!check_code(&user, &DeviceId::from("other-device".to_owned()), "123456", 3, 50));
        assert!(!check_code(&user, &device, "123456", 3, 100));
        PENDING.remove(&user);
        let (user, device) = pending("nd-user-1", "nd-device-1", "123456", 100);
        assert!(check_code(&user, &device, "123456", 3, 50));
        PENDING.remove(&user);
    }

    #[test]
    fn code_is_burned_after_the_attempt_limit() {
        let (user, device) = pending("nd-user-2", "nd-device-2", "654321", i64::MAX);
        assert!(!check_code(&user, &device, "000000", 3, 0));
        assert!(!check_code(&user, &device, "000001", 3, 0));
        assert!(!check_code(&user, &device, "000002", 3, 0));
        // The right code no longer helps, a new one has to be mailed
        assert!(!check_code(&user, &device, "654321", 3, 0));
        PENDING.remove(&user);
    }

    #[test]
    fn parallel_guesses_are_bounded() {
        let (user, device) = pending("nd-user-3", "nd-device-3", "999999", i64::MAX);
        let compared = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..64)
                .map(|_| {
                    scope.spawn(|| {
                        check_code(&user, &device, "000000", 3, 0);
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
            PENDING.get(&user).map(|p| p.attempts).unwrap()
        });
        assert_eq!(compared, 64);
        // Only the first 3 attempts were compared, the right code is refused now
        assert!(!check_code(&user, &device, "999999", 3, 0));
        PENDING.remove(&user);
    }

    #[test]
    fn missing_code_is_refused() {
        assert!(!check_code(
            &UserId::from("nd-user-none".to_owned()),
            &DeviceId::from("nd-device-none".to_owned()),
            "123456",
            3,
            0
        ));
    }
}
