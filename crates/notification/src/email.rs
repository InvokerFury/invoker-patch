//! SMTP email.

use std::time::Duration;

use lettre::message::{Mailbox, MessageBuilder, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use serde::{Deserialize, Serialize};

use crate::{Message, SendError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Implicit TLS (usually port 465).
    Tls,
    /// STARTTLS, required (usually port 587).
    Starttls,
    /// No encryption: only for a relay on the same host (localhost).
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSettings {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    /// SMTP login; the password is the channel's secret.
    #[serde(default)]
    pub username: Option<String>,
    pub from: String,
    pub to: Vec<String>,
}

fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

impl EmailSettings {
    pub fn validate(&self, has_secret: bool) -> Result<(), String> {
        let host = self.host.trim();
        if host.is_empty()
            || host.len() > 253
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            return Err("host must be a host name or IP address".into());
        }
        if self.port == 0 {
            return Err("port must be set".into());
        }
        if self.tls == TlsMode::None && !is_local(host) {
            return Err("unencrypted SMTP is only allowed to a relay on localhost".into());
        }
        if self.username.as_deref().is_some_and(|u| !u.is_empty()) != has_secret {
            return Err("set both the SMTP username and password, or neither".into());
        }
        self.from
            .parse::<Mailbox>()
            .map_err(|_| "from is not a valid address".to_owned())?;
        if self.to.is_empty() || self.to.len() > 50 {
            return Err("give 1 to 50 recipients".into());
        }
        for t in &self.to {
            t.parse::<Mailbox>()
                .map_err(|_| format!("recipient {t:?} is not a valid address"))?;
        }
        Ok(())
    }
}

pub struct Attachment {
    pub name: String,
    /// MIME type.
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// An email that is not an alert, such as a report.
pub struct Mail {
    pub subject: String,
    pub text: String,
    pub attachment: Attachment,
}

fn headers(s: &EmailSettings, to: &[String], subject: &str) -> Result<MessageBuilder, SendError> {
    let from: Mailbox = s
        .from
        .parse()
        .map_err(|_| SendError::permanent("invalid sender address"))?;
    let mut builder = lettre::Message::builder()
        .from(from)
        .subject(crate::one_line(subject));
    for t in to {
        let to: Mailbox = t
            .parse()
            .map_err(|_| SendError::permanent(format!("invalid recipient {t}")))?;
        builder = builder.to(to);
    }
    Ok(builder)
}

fn build_error(e: impl std::fmt::Display) -> SendError {
    SendError::permanent(format!("building the email: {e}"))
}

pub(crate) async fn send(
    s: &EmailSettings,
    password: Option<&str>,
    msg: &Message,
    timeout: Duration,
) -> Result<(), SendError> {
    let email = headers(s, &s.to, &msg.subject())?
        .header(ContentType::TEXT_PLAIN)
        .body(msg.text())
        .map_err(build_error)?;
    transmit(s, password, email, timeout).await
}

pub(crate) async fn send_mail(
    s: &EmailSettings,
    password: Option<&str>,
    to: &[String],
    mail: Mail,
    timeout: Duration,
) -> Result<(), SendError> {
    let kind = ContentType::parse(mail.attachment.content_type).map_err(build_error)?;
    let email = headers(s, to, &mail.subject)?
        .multipart(
            MultiPart::mixed()
                .singlepart(SinglePart::plain(mail.text))
                .singlepart(
                    lettre::message::Attachment::new(mail.attachment.name)
                        .body(mail.attachment.body, kind),
                ),
        )
        .map_err(build_error)?;
    transmit(s, password, email, timeout).await
}

async fn transmit(
    s: &EmailSettings,
    password: Option<&str>,
    email: lettre::Message,
    timeout: Duration,
) -> Result<(), SendError> {
    let host = s.host.trim();
    let mut transport = match s.tls {
        TlsMode::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host),
        TlsMode::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host),
        TlsMode::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            host,
        )),
    }
    .map_err(|e| SendError::permanent(format!("SMTP setup: {e}")))?
    .port(s.port)
    .timeout(Some(timeout));
    if let (Some(user), Some(pw)) = (s.username.as_deref().filter(|u| !u.is_empty()), password) {
        transport = transport.credentials(Credentials::new(user.to_owned(), pw.to_owned()));
    }
    // The timeout above covers the connection only. A large report needs
    // longer, here at 50 KB per second.
    let limit = timeout * 2 + Duration::from_secs(email.formatted().len() as u64 / 50_000);
    let Ok(sent) = tokio::time::timeout(limit, transport.build().send(email)).await else {
        return Err(SendError::retry("SMTP error: the server stopped answering"));
    };
    match sent {
        Ok(_) => Ok(()),
        // 5xx replies (bad recipient, authentication refused) are permanent.
        Err(e) if e.is_permanent() => Err(SendError::permanent(format!("SMTP refused: {e}"))),
        Err(e) => Err(SendError::retry(format!("SMTP error: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> EmailSettings {
        EmailSettings {
            host: "smtp.example.com".into(),
            port: 587,
            tls: TlsMode::Starttls,
            username: Some("alerts".into()),
            from: "Invoker Patch <alerts@example.com>".into(),
            to: vec!["secops@example.com".into()],
        }
    }

    #[tokio::test]
    async fn a_server_that_goes_silent_does_not_block() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let mut s = settings();
        s.host = "127.0.0.1".into();
        s.port = l.local_addr().expect("address").port();
        s.tls = TlsMode::None;
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.expect("accept");
            c.write_all(b"220 ready\r\n").await.expect("greeting");
            // Reads everything and never answers.
            while c.read(&mut [0; 1024]).await.is_ok_and(|n| n > 0) {}
        });
        let mail = Mail {
            subject: "Report".into(),
            text: "Text".into(),
            attachment: Attachment {
                name: "a.csv".into(),
                content_type: "text/csv",
                body: b"a,b".to_vec(),
            },
        };
        let to = s.to.clone();
        let send = send_mail(&s, None, &to, mail, Duration::from_millis(200));
        let e = tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .expect("it hangs")
            .expect_err("no answer");
        assert!(e.retryable, "{e}");
    }

    #[test]
    fn validation() {
        assert!(settings().validate(true).is_ok());
        assert!(
            settings().validate(false).is_err(),
            "username without password"
        );
        let mut s = settings();
        s.tls = TlsMode::None;
        assert!(s.validate(true).is_err(), "plain SMTP to a remote host");
        s.host = "localhost".into();
        assert!(s.validate(true).is_ok());
        let mut s = settings();
        s.to = vec!["not an address".into()];
        assert!(s.validate(true).is_err());
        let mut s = settings();
        s.host = "smtp.example.com\r\nX".into();
        assert!(s.validate(true).is_err());
    }
}
