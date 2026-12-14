//! Message rendering. Everything that reaches Telegram goes through `escape`
//! first: hostnames and platforms are client-supplied and untrusted.

use std::time::{Duration, SystemTime};

use approval::{Outcome, WithdrawReason};
use chrono::{DateTime, Utc};
use hcl_core::ids::ApprovalRef;
use hcl_core::wire::MessageLanguage;

use crate::texts::Texts;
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

/// `until 15:55 UTC` in the language of the card.
fn until_text(time: SystemTime, now: SystemTime, language: MessageLanguage) -> String {
    let stamp = time_text(time, now);
    match language {
        MessageLanguage::En => format!("until {stamp}"),
        MessageLanguage::Ru => format!("до {stamp}"),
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
    /// The lease renews itself until this moment without a new decision.
    pub renewal_continuous: bool,
    pub chain_ttl_seconds: u32,
    pub session_id: &'a str,
    pub requested_at: SystemTime,
    pub expires_at: SystemTime,
}

pub fn request_text(view: &RequestView<'_>, now: SystemTime, language: MessageLanguage) -> String {
    let texts = Texts::for_language(language);

    // The computer name is what a human uses to recognise the machine, so it is
    // never "unknown": when the client did not send one, the client id stands in
    // — it is the name the operator actually configured on the server.
    let clean = |value: Option<&str>, max: usize| {
        value.and_then(|raw| {
            let sanitized = sanitize(raw, max);
            (!sanitized.is_empty()).then_some(sanitized)
        })
    };
    let hostname = clean(view.hostname, 64);
    let client_id = clean(Some(view.client_id), 64).unwrap_or_default();
    let computer = hostname.clone().unwrap_or_else(|| client_id.clone());
    let platform = clean(view.platform, 32);

    let computer_line = match &platform {
        Some(platform) => format!("{}: {computer} ({platform})", texts.computer_label()),
        None => format!("{}: {computer}", texts.computer_label()),
    };
    // The profile only earns a line when it says something the computer name
    // does not: two hosts with the same label would otherwise look identical.
    let client_line = (computer != client_id)
        .then(|| format!("{}: <code>{client_id}</code>", texts.client_label()));

    let mut facts = vec![computer_line];
    if let Some(line) = client_line {
        facts.push(line);
    }
    facts.push(format!(
        "{}: <code>{}</code>",
        texts.address_label(),
        sanitize(&view.peer_ip.to_string(), 64)
    ));
    facts.push(format!(
        "{}: {}",
        texts.wants_label(),
        texts.wants(view.proxy_route_count, view.direct_secret_count)
    ));
    // One phrase, not two joined by a comma: "8 hours, until 15:55" reads as a
    // list, "8 hours until 15:55" reads as a sentence.
    // The lease ends `lease_ttl` after the request — not at the approval
    // deadline. The old wording joined the two and read "for 8 hours until
    // 12:03", where 12:03 was the session expiry two minutes away.
    let lease_end = view.requested_at + Duration::from_secs(u64::from(view.lease_ttl_seconds));
    let until = until_text(lease_end, now, language);
    facts.push(format!(
        "{}: {} {until}",
        texts.for_label(),
        texts.duration(view.lease_ttl_seconds)
    ));
    // One Approve covers the whole continuous chain, not just one lease. The
    // approver must see that horizon: otherwise the card says "8 hours" while
    // the same decision lasts up to `chain_ttl`.
    if view.renewal_continuous && view.chain_ttl_seconds > 0 {
        let chain_end = view.requested_at + Duration::from_secs(u64::from(view.chain_ttl_seconds));
        let chain_until = time_text(chain_end, now);
        facts.push(match language {
            MessageLanguage::En => {
                format!("Renewal: automatic until {chain_until}, without asking again")
            }
            MessageLanguage::Ru => {
                format!("Продление: автоматически до {chain_until}, без повторного подтверждения")
            }
        });
    }
    // The window a human actually races: show it explicitly, with the time
    // left, so a card that is about to expire is obvious before it does.
    let deadline = time_text(view.expires_at, now);
    let left = view.expires_at.duration_since(now).unwrap_or_default();
    facts.push(format!(
        "{}: {deadline} ({})",
        texts.decision_label(),
        texts.time_left(left.as_secs())
    ));

    format!(
        "🔐 <b>{}</b>\n\n{}\n\n{}\n\n<i>{}</i>",
        texts.title(),
        facts.join("\n"),
        texts.deny_hint(),
        texts.reference(
            &sanitize(view.session_id, 8),
            &time_text(view.requested_at, now)
        ),
    )
}

pub fn approver_text(username: Option<&str>, approver_id: i64) -> String {
    match username {
        Some(name) if !name.is_empty() => format!("@{}", sanitize(name, 32)),
        _ => format!("<code>{approver_id}</code>"),
    }
}

pub fn outcome_line(
    outcome: Outcome,
    username: Option<&str>,
    now: SystemTime,
    language: MessageLanguage,
) -> Option<String> {
    let texts = Texts::for_language(language);
    let line = match outcome {
        Outcome::Approved {
            approver,
            lease_expires_at,
            ..
        } => {
            let who = approver_text(username, approver);
            match lease_expires_at {
                Some(lease) => texts.approved_with_lease(&time_text(lease, now), &who),
                None => texts.approved_secrets(&who),
            }
        }
        Outcome::Denied { approver, .. } => texts.denied(&approver_text(username, approver)),
        Outcome::Revoked { approver, .. } => texts.revoked(&approver_text(username, approver)),
        Outcome::LeaseExpired => texts.lease_expired().to_string(),
        Outcome::Expired => texts.expired().to_string(),
        Outcome::Cancelled => texts.cancelled().to_string(),
        Outcome::Withdrawn(reason) => match reason {
            WithdrawReason::ShuttingDown => texts.withdrawn_shutdown().to_string(),
            WithdrawReason::ProfileRemoved => texts.withdrawn_profile().to_string(),
            WithdrawReason::SessionCancelled => texts.cancelled().to_string(),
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

/// Informational message for a lease the server extended on its own. It has
/// no buttons: the decision was "keep the existing access", and the revoke
/// button on the original card remains the way to stop it.
pub fn renewal_text(
    client_id: &str,
    expires_at: SystemTime,
    chain_expires_at: SystemTime,
    now: SystemTime,
    language: MessageLanguage,
) -> String {
    let client = sanitize(client_id, 64);
    let until = time_text(expires_at, now);
    let chain = time_text(chain_expires_at, now);
    match language {
        MessageLanguage::En => format!(
            "Lease for <code>{client}</code> was extended automatically until {until}.\n\
             The continuous chain ends at {chain}; after that a human will be asked again."
        ),
        MessageLanguage::Ru => format!(
            "Лиз для <code>{client}</code> продлён автоматически до {until}.\n\
             Непрерывная цепочка заканчивается {chain}; после этого снова спросят человека."
        ),
    }
}

/// One reminder for a card that is still pending. It repeats the deadline,
/// not the decision: the card above stays valid and its buttons still work.
pub fn reminder_text(client_id: &str, minutes_left: u32, language: MessageLanguage) -> String {
    let client = sanitize(client_id, 64);
    match language {
        MessageLanguage::En => format!(
            "Reminder: the access request for <code>{client}</code> above expires in \
             {minutes_left} min. The buttons on it still work."
        ),
        MessageLanguage::Ru => format!(
            "Напоминание: запрос доступа для <code>{client}</code> выше истекает через \
             {minutes_left} мин. Кнопки на нём ещё работают."
        ),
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
                client_id: "win-prod-01",
                hostname: Some("<script>alert(1)</script>\u{7}"),
                platform: Some("linux"),
                peer_ip: "203.0.113.14".parse().unwrap(),
                direct_secret_count: 1,
                proxy_route_count: 2,
                lease_ttl_seconds: 28_800,
                renewal_continuous: false,
                chain_ttl_seconds: 0,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(120),
            },
            now(),
            MessageLanguage::Ru,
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
                renewal_continuous: false,
                chain_ttl_seconds: 0,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(120),
            },
            now(),
            MessageLanguage::Ru,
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
            MessageLanguage::Ru,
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
            assert_eq!(
                outcome_line(outcome, None, now(), MessageLanguage::Ru).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn pluralizes_counts() {
        // Russian has three forms; English two. Both are exercised through the
        // text API so a wrong form cannot slip through a helper-only test.
        let ru = Texts::for_language(MessageLanguage::Ru);
        assert!(ru.duration(5 * 3600).ends_with("часов"));
        assert!(ru.duration(11 * 3600).ends_with("часов"));
        assert!(ru.duration(21 * 3600).ends_with("час"));
        assert!(ru.duration(2 * 3600).ends_with("часа"));

        let en = Texts::for_language(MessageLanguage::En);
        assert_eq!(en.duration(3600), "1 hour");
        assert_eq!(en.duration(3 * 3600), "3 hours");
        assert_eq!(en.wants(2, 0), "to reach 2 services");
        assert_eq!(en.wants(1, 1), "to reach 1 service and to read 1 password");
    }

    /// The lease and the approval window are two different clocks. Joining them
    /// made the card say "for 8 hours until 12:03", where 12:03 was the session
    /// expiry two minutes away — the first thing an operator misreads.
    #[test]
    fn the_card_separates_the_lease_from_the_approval_deadline() {
        let text = request_text(
            &RequestView {
                client_id: "hcl-laptop",
                hostname: Some("hcl-laptop"),
                platform: Some("windows"),
                peer_ip: "203.0.113.14".parse().unwrap(),
                direct_secret_count: 0,
                proxy_route_count: 2,
                lease_ttl_seconds: 28_800,
                renewal_continuous: false,
                chain_ttl_seconds: 0,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(900),
            },
            now(),
            MessageLanguage::Ru,
        );
        // 12:01:03 + 8 h, not the approval deadline.
        assert!(text.contains("до 20:01:03 UTC"), "{text}");
        assert!(text.contains("Решить до: 12:16:03 UTC"), "{text}");
        assert!(text.contains("ещё 15 минут"), "{text}");
    }

    /// The card must always name the machine. "unknown" was useless to the
    /// person deciding: they could not tell their own host from a stranger's.
    #[test]
    fn the_computer_is_named_even_without_a_hostname() {
        let text = request_text(
            &RequestView {
                client_id: "hcl-laptop",
                hostname: None,
                platform: None,
                peer_ip: "203.0.113.14".parse().unwrap(),
                direct_secret_count: 0,
                proxy_route_count: 2,
                lease_ttl_seconds: 28_800,
                renewal_continuous: false,
                chain_ttl_seconds: 0,
                session_id: "7f2a91c4deadbeef",
                requested_at: now(),
                expires_at: now() + Duration::from_secs(120),
            },
            now(),
            MessageLanguage::En,
        );
        assert!(text.contains("Computer: hcl-laptop"), "{text}");
        assert!(!text.to_lowercase().contains("unknown"), "{text}");
        // The profile line would repeat the same value, so it is not printed.
        assert!(!text.contains("Client id"), "{text}");
    }

    /// One Approve covers the whole continuous chain: the card must say so.
    #[test]
    fn a_continuous_lease_card_shows_the_chain_horizon() {
        let view = RequestView {
            client_id: "hcl-laptop",
            hostname: Some("DESKTOP-7Q2"),
            platform: Some("windows"),
            peer_ip: "203.0.113.14".parse().unwrap(),
            direct_secret_count: 0,
            proxy_route_count: 2,
            lease_ttl_seconds: 28_800,
            renewal_continuous: true,
            chain_ttl_seconds: 7 * 86_400,
            session_id: "7f2a91c4deadbeef",
            requested_at: now(),
            expires_at: now() + Duration::from_secs(1_800),
        };
        let ru = request_text(&view, now(), MessageLanguage::Ru);
        assert!(ru.contains("Продление: автоматически до"), "{ru}");
        assert!(ru.contains("без повторного подтверждения"), "{ru}");
        let en = request_text(&view, now(), MessageLanguage::En);
        assert!(en.contains("Renewal: automatic until"), "{en}");

        // Without continuous renewal the line would be a lie.
        let off = RequestView {
            renewal_continuous: false,
            chain_ttl_seconds: 0,
            ..view
        };
        let text = request_text(&off, now(), MessageLanguage::Ru);
        assert!(!text.contains("Продление:"), "{text}");
    }

    /// When the client id says more than the hostname, both are shown — that is
    /// how two machines with the same name can be told apart.
    #[test]
    fn the_client_id_appears_only_when_it_differs_from_the_hostname() {
        let view = |hostname: &'static str| RequestView {
            client_id: "hcl-laptop",
            hostname: Some(hostname),
            platform: Some("windows"),
            peer_ip: "203.0.113.14".parse().unwrap(),
            direct_secret_count: 0,
            proxy_route_count: 2,
            lease_ttl_seconds: 28_800,
            renewal_continuous: false,
            chain_ttl_seconds: 0,
            session_id: "7f2a91c4deadbeef",
            requested_at: now(),
            expires_at: now() + Duration::from_secs(120),
        };
        let different = request_text(&view("DESKTOP-7Q2"), now(), MessageLanguage::En);
        assert!(
            different.contains("Computer: DESKTOP-7Q2 (windows)"),
            "{different}"
        );
        assert!(
            different.contains("Client id: <code>hcl-laptop</code>"),
            "{different}"
        );

        let same = request_text(&view("hcl-laptop"), now(), MessageLanguage::En);
        assert!(!same.contains("Client id"), "{same}");
    }

    /// English is what an outside reader sees, Russian is opt-in; both must say
    /// the same things with correct plurals.
    #[test]
    fn both_languages_render_the_same_facts() {
        let view = RequestView {
            client_id: "hcl-desktop",
            hostname: Some("HCL-DESKTOP"),
            platform: Some("windows"),
            peer_ip: "203.0.113.20".parse().unwrap(),
            direct_secret_count: 0,
            proxy_route_count: 2,
            lease_ttl_seconds: 28_800,
            renewal_continuous: false,
            chain_ttl_seconds: 0,
            session_id: "7f2a91c4deadbeef",
            requested_at: now(),
            expires_at: now() + Duration::from_secs(120),
        };
        let en = request_text(&view, now(), MessageLanguage::En);
        for expected in [
            "A program asks for access to your keys",
            "Computer: HCL-DESKTOP (windows)",
            "Address: <code>203.0.113.20</code>",
            "Wants: to reach 2 services",
            "For: 8 hours until",
            "If this was not you, press",
        ] {
            assert!(en.contains(expected), "missing `{expected}` in:\n{en}");
        }

        let ru = request_text(&view, now(), MessageLanguage::Ru);
        for expected in [
            "Вас просят пустить программу к ключам",
            "Компьютер: HCL-DESKTOP (windows)",
            "Хочет: подключиться к 2 сервисам",
            "На сколько: на 8 часов до",
        ] {
            assert!(ru.contains(expected), "missing `{expected}` in:\n{ru}");
        }
        // The buttons follow the same setting.
        assert_eq!(
            Texts::for_language(MessageLanguage::En).button_deny(),
            "⛔ Deny"
        );
        assert_eq!(
            Texts::for_language(MessageLanguage::Ru).button_deny(),
            "⛔ Не пускать"
        );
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
