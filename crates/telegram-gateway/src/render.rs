//! Message rendering. Everything that reaches Telegram goes through `escape`
//! first: hostnames and platforms are client-supplied and untrusted.

use std::time::{Duration, SystemTime};

use approval::{Outcome, WithdrawReason};
use chrono::{DateTime, Utc};
use hcl_core::ids::ApprovalRef;
use teloxide::utils::html::escape;

pub const CALLBACK_APPROVE: &str = "hcl:a:";
pub const CALLBACK_DENY: &str = "hcl:d:";
pub const CALLBACK_REVOKE: &str = "hcl:r:";

pub fn callback_data(prefix: &str, approval_ref: &ApprovalRef) -> String {
    format!("{prefix}{}", approval_ref.encode())
}

/// Strips control characters, truncates to `max` characters, then HTML-escapes.
pub fn sanitize(value: &str, max: usize) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    escape(&cleaned)
}

fn plural_ru(count: u32, one: &str, few: &str, many: &str) -> String {
    let word = match count % 100 {
        11..=14 => many,
        _ => match count % 10 {
            1 => one,
            2..=4 => few,
            _ => many,
        },
    };
    format!("{count} {word}")
}

/// Human wording for a duration. Messages for people say "8 часов", not "TTL 8 ч".
fn duration_text(seconds: u32) -> String {
    if seconds >= 3600 && seconds % 3600 == 0 {
        plural_ru(seconds / 3600, "час", "часа", "часов")
    } else if seconds >= 60 && seconds % 60 == 0 {
        plural_ru(seconds / 60, "минуту", "минуты", "минут")
    } else {
        plural_ru(seconds, "секунду", "секунды", "секунд")
    }
}

pub fn time_text(time: SystemTime, now: SystemTime) -> String {
    let dt: DateTime<Utc> = time.into();
    let now: DateTime<Utc> = now.into();
    if dt.date_naive() == now.date_naive() {
        dt.format("%H:%M:%S UTC").to_string()
    } else {
        dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
    }
}

pub struct RequestView<'a> {
    pub client_id: &'a str,
    pub hostname: Option<&'a str>,
    pub platform: Option<&'a str>,
    pub peer_ip: std::net::IpAddr,
    pub direct_secret_count: u16,
    pub proxy_route_count: u16,
    pub lease_ttl_seconds: u32,
    pub session_id: &'a str,
    pub requested_at: SystemTime,
    pub expires_at: SystemTime,
}

pub fn request_text(view: &RequestView<'_>, now: SystemTime) -> String {
    let host = view
        .hostname
        .and_then(|h| {
            let sanitized = sanitize(h, 64);
            if sanitized.is_empty() {
                None
            } else {
                Some(sanitized)
            }
        })
        .unwrap_or_else(|| "<i>не указан</i>".to_string());
    let platform = view
        .platform
        .and_then(|p| {
            let sanitized = sanitize(p, 32);
            if sanitized.is_empty() {
                None
            } else {
                Some(sanitized)
            }
        })
        .unwrap_or_else(|| "<i>не указана</i>".to_string());

    let mut wants = Vec::new();
    if view.proxy_route_count > 0 {
        wants.push(format!(
            "подключиться к {}",
            plural_ru(
                u32::from(view.proxy_route_count),
                "сервису",
                "сервисам",
                "сервисам"
            )
        ));
    }
    if view.direct_secret_count > 0 {
        wants.push(format!(
            "прочитать {}",
            plural_ru(
                u32::from(view.direct_secret_count),
                "пароль",
                "пароля",
                "паролей"
            )
        ));
    }
    let wants = if wants.is_empty() {
        "ничего не запрошено".to_string()
    } else {
        wants.join(" и ")
    };

    // Only the owner's judgment matters here: give the device name and address
    // (so a foreign request is obvious), never the secret values or IT jargon.
    format!(
        "🔐 <b>Вас просят пустить программу к ключам</b>\n\n\
         Компьютер: {host} ({platform}), адрес <code>{}</code>.\n\
         Хочет: {wants}.\n\
         На сколько: на {}, до {}.\n\n\
         Если это были не вы — нажмите «Не пускать».\n\n\
         <i>Для поддержки: запрос <code>{}</code>, создан {}.</i>",
        sanitize(&view.peer_ip.to_string(), 64),
        duration_text(view.lease_ttl_seconds),
        time_text(view.expires_at, now),
        sanitize(view.session_id, 8),
        time_text(view.requested_at, now),
    )
}

pub fn approver_text(username: Option<&str>, approver_id: i64) -> String {
    match username {
        Some(name) if !name.is_empty() => format!("@{}", sanitize(name, 32)),
        _ => format!("<code>{approver_id}</code>"),
    }
}

pub fn outcome_line(outcome: Outcome, username: Option<&str>, now: SystemTime) -> Option<String> {
    let line = match outcome {
        Outcome::Approved {
            approver,
            lease_expires_at,
            ..
        } => {
            let who = approver_text(username, approver);
            match lease_expires_at {
                Some(lease) => format!(
                    "🟢 Доступ открыт до {}. Одобрил {who}.",
                    time_text(lease, now)
                ),
                None => format!("✅ Готово. Пароли выданы, одобрил {who}."),
            }
        }
        Outcome::Denied { approver, .. } => {
            format!("⛔ Не пустили: {}.", approver_text(username, approver))
        }
        Outcome::Revoked { approver, .. } => {
            format!("🛑 Доступ закрыт: {}.", approver_text(username, approver))
        }
        Outcome::LeaseExpired => "⌛ Время доступа вышло.".to_string(),
        Outcome::Expired => "⌛ Не подтверждено вовремя — доступ не выдан.".to_string(),
        Outcome::Cancelled => "Отменено программой.".to_string(),
        Outcome::Withdrawn(reason) => match reason {
            WithdrawReason::ShuttingDown => "Сервер перезапускается.".to_string(),
            WithdrawReason::ProfileRemoved => "Настройки удалены.".to_string(),
            WithdrawReason::SessionCancelled => "Отменено программой.".to_string(),
        },
    };
    Some(line)
}

/// Terminal outcomes remove the keyboard; an approved lease keeps the live
/// `Revoke` button for its whole TTL.
pub fn keeps_revoke_button(outcome: Outcome, has_proxy: bool) -> bool {
    has_proxy
        && matches!(
            outcome,
            Outcome::Approved {
                lease_expires_at: Some(_),
                ..
            }
        )
}

pub fn compose(base: &str, line: &str) -> String {
    format!("{base}\n\n<i>{line}</i>")
}

/// Only for logging: never log message text, which derives from client input.
pub fn describe_outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Approved { .. } => "approved",
        Outcome::Denied { .. } => "denied",
        Outcome::Revoked { .. } => "revoked",
        Outcome::LeaseExpired => "lease_expired",
        Outcome::Expired => "expired",
        Outcome::Cancelled => "cancelled",
        Outcome::Withdrawn(_) => "withdrawn",
    }
}

pub fn retry_after(err: &teloxide::RequestError) -> Option<Duration> {
    match err {
        teloxide::RequestError::RetryAfter(seconds) => Some(seconds.duration()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> SystemTime {
        Utc.with_ymd_and_hms(2026, 2, 10, 12, 1, 3).unwrap().into()
    }

    #[test]
    fn escapes_hostile_hostname() {
        let text = request_text(
            &RequestView {
                client_id: "tenant",
                hostname: Some("<script>alert(1)</script>\u{7}"),
                platform: Some("linux"),
                peer_ip: "203.0.113.14".parse().unwrap(),
                direct_secret_count: 1,
                proxy_route_count: 2,
                lease_ttl_seconds: 28_800,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(120),
            },
            now(),
        );
        assert!(text.contains("&lt;script&gt;"));
        assert!(!text.contains("<script>"));
        assert!(text.contains("1 пароль"));
        assert!(text.contains("2 сервисам"));
        assert!(text.contains("на 8 часов"));
        assert!(text.contains("запрос <code>7f2a91c4</code>"));
        for jargon in ["Тенант", "tenant", "TTL", "proxy", "direct", "Сессия:"] {
            assert!(!text.contains(jargon), "message must not say `{jargon}`");
        }
    }

    /// The approval message is the one place a tenant's metadata reaches a human
    /// chat, so it must carry the counts from the `HCL1` header and nothing that
    /// could name or reveal a secret value.
    #[test]
    fn the_request_text_carries_counts_but_no_secret_material() {
        let text = request_text(
            &RequestView {
                client_id: "hermes-win-prod-01",
                hostname: Some("win-prod-01"),
                platform: Some("windows"),
                peer_ip: "203.0.113.14".parse().unwrap(),
                direct_secret_count: 3,
                proxy_route_count: 1,
                lease_ttl_seconds: 600,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(120),
            },
            now(),
        );
        // Counts and routing are visible; identifiers and annotation are not.
        assert!(text.contains("3 пароля"));
        assert!(text.contains("1 сервису"));
        for forbidden in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "sk-",
            "hcl_lease_",
            "auth_token",
            "password",
            "tenant",
            "TTL",
            "proxy",
            "direct",
        ] {
            assert!(
                !text.contains(forbidden),
                "approval text must not mention `{forbidden}`"
            );
        }
        // The session id is truncated, never printed whole.
        assert!(text.contains("7f2a91c4"));
        assert!(!text.contains("7f2a91c4deadbeef"));
    }

    #[test]
    fn outcome_lines_use_everyday_words() {
        let approved = outcome_line(
            Outcome::Approved {
                approver: 11,
                decided_at: now(),
                lease_expires_at: Some(now() + Duration::from_secs(3600)),
            },
            Some("owner"),
            now(),
        )
        .unwrap();
        assert!(approved.contains("Доступ открыт до 13:01:03 UTC"));
        assert!(!approved.contains("прокси"));

        for (outcome, expected) in [
            (Outcome::LeaseExpired, "⌛ Время доступа вышло."),
            (
                Outcome::Expired,
                "⌛ Не подтверждено вовремя — доступ не выдан.",
            ),
            (Outcome::Cancelled, "Отменено программой."),
        ] {
            assert_eq!(outcome_line(outcome, None, now()).unwrap(), expected);
        }
    }

    #[test]
    fn pluralizes_counts() {
        assert!(plural_ru(5, "секрет", "секрета", "секретов").ends_with("секретов"));
        assert!(plural_ru(11, "секрет", "секрета", "секретов").ends_with("секретов"));
        assert!(plural_ru(21, "секрет", "секрета", "секретов").ends_with("секрет"));
    }

    #[test]
    fn formats_dates_with_and_without_year() {
        let later = now() + Duration::from_secs(86_400);
        assert_eq!(time_text(now(), now()), "12:01:03 UTC");
        assert!(time_text(later, now()).starts_with("2026-02-11"));
    }

    #[test]
    fn callback_data_fits_telegram_limit() {
        let approval_ref = ApprovalRef::from_bytes([7u8; 16]);
        let data = callback_data(CALLBACK_APPROVE, &approval_ref);
        assert_eq!(data, format!("hcl:a:{}", approval_ref.encode()));
        assert!(data.len() <= 64);
    }

    #[test]
    fn revoke_button_only_for_live_proxy_lease() {
        let approved = Outcome::Approved {
            approver: 1,
            decided_at: now(),
            lease_expires_at: Some(now() + Duration::from_secs(3600)),
        };
        assert!(keeps_revoke_button(approved, true));
        assert!(!keeps_revoke_button(approved, false));
        assert!(!keeps_revoke_button(Outcome::Cancelled, true));
    }
}
