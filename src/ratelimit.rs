use std::{
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    sync::LazyLock,
    time::Duration,
};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};

use crate::{CONFIG, Error, auth::ClientIp, db::models::UserId};

type Limiter<T = IpAddr> = RateLimiter<T, DashMapStateStore<T>, DefaultClock>;

static LIMITER_LOGIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.login_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.login_ratelimit_max_burst())).expect("Non-zero login ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero login ratelimit seconds").allow_burst(burst))
});

static LIMITER_ADMIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.admin_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.admin_ratelimit_max_burst())).expect("Non-zero admin ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero admin ratelimit seconds").allow_burst(burst))
});

static LIMITER_UNAUTHENTICATED: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.unauthenticated_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.unauthenticated_ratelimit_max_burst()))
        .expect("Non-zero unauthenticated ratelimit burst");
    RateLimiter::keyed(
        Quota::with_period(seconds).expect("Non-zero unauthenticated ratelimit seconds").allow_burst(burst),
    )
});

/// Keyed by account instead of by address: a 6 digit TOTP or email code can otherwise be brute forced by an
/// attacker who knows the master password and spreads the guesses over many addresses, or sends them in parallel
/// so that the stored attempt counters never see more than one failure.
static LIMITER_TWO_FACTOR_USER: LazyLock<Limiter<UserId>> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.two_factor_user_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.two_factor_user_ratelimit_max_burst()))
        .expect("Non-zero two factor user ratelimit burst");
    RateLimiter::keyed(
        Quota::with_period(seconds).expect("Non-zero two factor user ratelimit seconds").allow_burst(burst),
    )
});

/// Every IPv6 customer, even a cheap VPS, is handed at least a whole /64, so keying the limiters on
/// the full address lets a single client rotate through 2^64 keys and never hit a limit.
/// IPv6 addresses are therefore grouped by `RATELIMIT_IPV6_PREFIX` (default /64), and IPv4-mapped
/// addresses are treated as the IPv4 address they carry.
fn ratelimit_key_with_prefix(ip: &IpAddr, prefix: u8) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let prefix = u32::from(prefix.min(128));
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Counts the request against `ip`, and against the X-Forwarded-For client too when the two disagree,
/// so a client can't escape the limit by spoofing whichever header the reverse proxy passes through.
fn check_client(limiter: &Limiter, ip: &ClientIp, ipv6_prefix: u8) -> bool {
    let primary = ratelimit_key_with_prefix(&ip.ip, ipv6_prefix);
    let primary_ok = limiter.check_key(&primary).is_ok();
    let alt_ok = ip
        .alt_ip
        .map(|alt| ratelimit_key_with_prefix(&alt, ipv6_prefix))
        .filter(|alt| alt != &primary)
        .is_none_or(|alt| limiter.check_key(&alt).is_ok());
    primary_ok && alt_ok
}

pub fn check_limit_unauthenticated(ip: &ClientIp) -> Result<(), Error> {
    if !check_client(&LIMITER_UNAUTHENTICATED, ip, CONFIG.ratelimit_ipv6_prefix()) {
        err_code!("Too many requests", 429);
    }
    Ok(())
}

pub fn check_limit_login(ip: &ClientIp) -> Result<(), Error> {
    if !check_client(&LIMITER_LOGIN, ip, CONFIG.ratelimit_ipv6_prefix()) {
        err_code!("Too many login requests", 429);
    }
    Ok(())
}

pub fn check_limit_admin(ip: &ClientIp) -> Result<(), Error> {
    if !check_client(&LIMITER_ADMIN, ip, CONFIG.ratelimit_ipv6_prefix()) {
        err_code!("Too many admin requests", 429);
    }
    Ok(())
}

/// Limits how many guessable codes (TOTP, email 2FA, protected action OTP) can be tried against one account,
/// independent of how many addresses the attempts come from.
pub fn check_limit_two_factor_user(user_id: &UserId) -> Result<(), Error> {
    match LIMITER_TWO_FACTOR_USER.check_key(user_id) {
        Ok(()) => Ok(()),
        Err(_e) => {
            warn!("Too many two factor attempts for user {user_id}, rate limiting the account");
            err_code!("Too many two-step login attempts, try again later", 429);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv4_is_kept_as_is() {
        assert_eq!(ratelimit_key_with_prefix(&ip("203.0.113.7"), 64), ip("203.0.113.7"));
    }

    #[test]
    fn ipv4_mapped_ipv6_collapses_to_ipv4() {
        assert_eq!(ratelimit_key_with_prefix(&ip("::ffff:203.0.113.7"), 64), ip("203.0.113.7"));
    }

    #[test]
    fn ipv6_addresses_in_the_same_prefix_share_a_key() {
        let a = ratelimit_key_with_prefix(&ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), 64);
        let b = ratelimit_key_with_prefix(&ip("2001:db8:1:2::1"), 64);
        let other = ratelimit_key_with_prefix(&ip("2001:db8:1:3::1"), 64);
        assert_eq!(a, ip("2001:db8:1:2::"));
        assert_eq!(a, b);
        assert_ne!(a, other);
    }

    #[test]
    fn ipv6_prefix_edges() {
        let addr = ip("2001:db8:1:2:3:4:5:6");
        assert_eq!(ratelimit_key_with_prefix(&addr, 128), addr);
        assert_eq!(ratelimit_key_with_prefix(&addr, 48), ip("2001:db8:1::"));
        assert_eq!(ratelimit_key_with_prefix(&addr, 0), ip("::"));
        assert_eq!(ratelimit_key_with_prefix(&addr, 200), addr);
    }

    #[test]
    fn spoofing_either_header_does_not_escape_the_limit() {
        let limiter: Limiter = RateLimiter::keyed(Quota::per_hour(NonZeroU32::new(3).unwrap()));
        let real = ip("198.51.100.20");
        // Apache-like: X-Real-IP spoofed, X-Forwarded-For has the real client
        for i in 0..3 {
            let spoofed = ClientIp {
                ip: format!("203.0.113.{i}").parse().unwrap(),
                alt_ip: Some(real),
            };
            assert!(check_client(&limiter, &spoofed, 64));
        }
        let spoofed = ClientIp {
            ip: ip("203.0.113.99"),
            alt_ip: Some(real),
        };
        assert!(!check_client(&limiter, &spoofed, 64));
        // nginx-like: X-Real-IP real, X-Forwarded-For spoofed
        let spoofed = ClientIp {
            ip: real,
            alt_ip: Some(ip("203.0.113.100")),
        };
        assert!(!check_client(&limiter, &spoofed, 64));
    }
}
