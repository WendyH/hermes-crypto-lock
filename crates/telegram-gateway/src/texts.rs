//! Every human-facing string of the approval channel, in one place.
//!
//! The messages are read by a person in a chat, not by a developer, so they are
//! not assembled from fragments at the call site: each language owns whole
//! sentences, its own plural rules and its own button labels. Adding a language
//! means adding one `impl`; nothing else needs to know.

use hcl_core::wire::MessageLanguage;

/// The wording of one language.
#[derive(Clone, Copy, Debug)]
pub struct Texts {
    pub language: MessageLanguage,
}

impl Texts {
    pub fn for_language(language: MessageLanguage) -> Self {
        Self { language }
    }

    /// Title of the card. Says what is being asked, in plain words.
    pub fn title(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "A program asks for access to your keys",
            MessageLanguage::Ru => "Вас просят пустить программу к ключам",
        }
    }

    pub fn computer_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Computer",
            MessageLanguage::Ru => "Компьютер",
        }
    }

    pub fn client_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Client id",
            MessageLanguage::Ru => "Профиль",
        }
    }

    pub fn address_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Address",
            MessageLanguage::Ru => "Адрес",
        }
    }

    pub fn wants_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Wants",
            MessageLanguage::Ru => "Хочет",
        }
    }

    pub fn for_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "For",
            MessageLanguage::Ru => "На сколько",
        }
    }

    /// Label for the approval deadline, which runs out before the lease does.
    pub fn decision_label(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Decide by",
            MessageLanguage::Ru => "Решить до",
        }
    }

    /// "14 minutes left" / "ещё 14 минут", for the approval deadline line.
    pub fn time_left(&self, seconds: u64) -> String {
        let secs = seconds.min(u64::from(u32::MAX)) as u32;
        match self.language {
            MessageLanguage::En => format!("{} left", self.duration_plain(secs)),
            MessageLanguage::Ru => format!("ещё {}", self.duration_plain(secs)),
        }
    }

    /// "2 services", "1 password".
    pub fn wants(&self, routes: u16, secrets: u16) -> String {
        let mut parts = Vec::new();
        if routes > 0 {
            parts.push(match self.language {
                MessageLanguage::En => format!(
                    "to reach {}",
                    plural_en(u32::from(routes), "service", "services")
                ),
                MessageLanguage::Ru => format!(
                    "подключиться к {}",
                    plural_ru(u32::from(routes), "сервису", "сервисам", "сервисам")
                ),
            });
        }
        if secrets > 0 {
            parts.push(match self.language {
                MessageLanguage::En => format!(
                    "to read {}",
                    plural_en(u32::from(secrets), "password", "passwords")
                ),
                MessageLanguage::Ru => format!(
                    "прочитать {}",
                    plural_ru(u32::from(secrets), "пароль", "пароля", "паролей")
                ),
            });
        }
        if parts.is_empty() {
            return match self.language {
                MessageLanguage::En => "nothing".to_string(),
                MessageLanguage::Ru => "ничего не запрошено".to_string(),
            };
        }
        let joiner = match self.language {
            MessageLanguage::En => " and ",
            MessageLanguage::Ru => " и ",
        };
        parts.join(joiner)
    }

    /// The duration as it reads after the `For:` label — Russian needs "на".
    pub fn duration(&self, seconds: u32) -> String {
        match self.language {
            MessageLanguage::En => self.duration_plain(seconds),
            MessageLanguage::Ru => format!("на {}", self.duration_plain(seconds)),
        }
    }

    /// "8 hours", "2 minutes", without any preposition.
    fn duration_plain(&self, seconds: u32) -> String {
        match self.language {
            MessageLanguage::En => {
                if seconds >= 3600 && seconds % 3600 == 0 {
                    plural_en(seconds / 3600, "hour", "hours")
                } else if seconds >= 60 && seconds % 60 == 0 {
                    plural_en(seconds / 60, "minute", "minutes")
                } else {
                    plural_en(seconds, "second", "seconds")
                }
            }
            MessageLanguage::Ru => {
                if seconds >= 3600 && seconds % 3600 == 0 {
                    plural_ru(seconds / 3600, "час", "часа", "часов")
                } else if seconds >= 60 && seconds % 60 == 0 {
                    plural_ru(seconds / 60, "минуту", "минуты", "минут")
                } else {
                    plural_ru(seconds, "секунду", "секунды", "секунд")
                }
            }
        }
    }

    /// The sentence under the facts: what to do if this was not you.
    pub fn deny_hint(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "If this was not you, press \u{201c}Deny\u{201d}.",
            MessageLanguage::Ru => "Если это были не вы — нажмите «Не пускать».",
        }
    }

    /// Support line: what to quote when something goes wrong.
    pub fn reference(&self, session: &str, created: &str) -> String {
        match self.language {
            MessageLanguage::En => {
                format!("For support: request <code>{session}</code>, created {created}.")
            }
            MessageLanguage::Ru => {
                format!("Для поддержки: запрос <code>{session}</code>, создан {created}.")
            }
        }
    }

    pub fn button_approve(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "✅ Approve",
            MessageLanguage::Ru => "✅ Одобрить",
        }
    }

    pub fn button_deny(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "⛔ Deny",
            MessageLanguage::Ru => "⛔ Не пускать",
        }
    }

    pub fn button_revoke(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "🛑 Revoke access",
            MessageLanguage::Ru => "🛑 Закрыть доступ",
        }
    }

    /// Result line appended under the card once a decision exists.
    pub fn approved_with_lease(&self, expires: &str, who: &str) -> String {
        match self.language {
            MessageLanguage::En => format!("🟢 Access granted until {expires}. Approved by {who}."),
            MessageLanguage::Ru => format!("🟢 Доступ открыт до {expires}. Одобрил {who}."),
        }
    }

    pub fn approved_secrets(&self, who: &str) -> String {
        match self.language {
            MessageLanguage::En => format!("✅ Done. Passwords delivered, approved by {who}."),
            MessageLanguage::Ru => format!("✅ Готово. Пароли выданы, одобрил {who}."),
        }
    }

    pub fn denied(&self, who: &str) -> String {
        match self.language {
            MessageLanguage::En => format!("⛔ Denied by {who}."),
            MessageLanguage::Ru => format!("⛔ Не пустили: {who}."),
        }
    }

    pub fn revoked(&self, who: &str) -> String {
        match self.language {
            MessageLanguage::En => format!("🛑 Access closed by {who}."),
            MessageLanguage::Ru => format!("🛑 Доступ закрыт: {who}."),
        }
    }

    pub fn lease_expired(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "⌛ The access time is over.",
            MessageLanguage::Ru => "⌛ Время доступа вышло.",
        }
    }

    pub fn expired(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "⌛ Not confirmed in time — access was not granted.",
            MessageLanguage::Ru => "⌛ Не подтверждено вовремя — доступ не выдан.",
        }
    }

    pub fn cancelled(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "Cancelled by the program.",
            MessageLanguage::Ru => "Отменено программой.",
        }
    }

    pub fn withdrawn_shutdown(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "The server is restarting.",
            MessageLanguage::Ru => "Сервер перезапускается.",
        }
    }

    pub fn withdrawn_profile(&self) -> &'static str {
        match self.language {
            MessageLanguage::En => "The configuration was removed.",
            MessageLanguage::Ru => "Настройки удалены.",
        }
    }

    /// Label used when a fact is genuinely absent. English never shows it for the
    /// computer name any more — the client id stands in — but a delivery or
    /// platform field can still be missing.
    pub fn unknown(&self, feminine: bool) -> &'static str {
        match self.language {
            MessageLanguage::En => "unknown",
            MessageLanguage::Ru => {
                if feminine {
                    "не указана"
                } else {
                    "не указан"
                }
            }
        }
    }
}

fn plural_en(count: u32, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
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
