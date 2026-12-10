use std::{
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    sync::LazyLock,
    time::Duration,
};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};

use crate::{CONFIG, Error, db::models::UserId};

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

/// Keyed by account instead of by address: a 6 digit TOTP code can otherwise be brute forced by an
/// attacker who knows the master password and spreads the guesses over many addresses.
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
fn ratelimit_key(ip: &IpAddr) -> IpAddr {
    ratelimit_key_with_prefix(ip, CONFIG.ratelimit_ipv6_prefix())
}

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

pub fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_UNAUTHENTICATED.check_key(&ratelimit_key(ip)) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many requests", 429);
        }
    }
}

pub fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_LOGIN.check_key(&ratelimit_key(ip)) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many login requests", 429);
        }
    }
}

pub fn check_limit_admin(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_ADMIN.check_key(&ratelimit_key(ip)) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many admin requests", 429);
        }
    }
}

/// Limits how many guessable second factor codes (TOTP) can be tried against one account,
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
}
