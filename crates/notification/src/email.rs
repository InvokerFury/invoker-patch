//! SMTP email.

use std::time::Duration;

use invoker_egress::Reach;
use lettre::message::{Mailbox, MessageBuilder, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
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
    // Some mail servers refuse or mark as spam what has no Message-ID.
    let id = format!("<{}@{}>", uuid::Uuid::new_v4(), from.email.domain());
    let mut builder = lettre::Message::builder()
        .message_id(Some(id))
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
    reach: Reach,
) -> Result<String, SendError> {
    let email = headers(s, &s.to, &msg.subject())?
        .header(ContentType::TEXT_PLAIN)
        .body(msg.text())
        .map_err(build_error)?;
    transmit(s, password, email, timeout, reach).await
}

pub(crate) async fn send_mail(
    s: &EmailSettings,
    password: Option<&str>,
    to: &[String],
    mail: Mail,
    timeout: Duration,
    reach: Reach,
) -> Result<String, SendError> {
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
    transmit(s, password, email, timeout, reach).await
}

/// A mail server with several addresses works when one of them does.
async fn first_that_answers(
    addresses: &[std::net::SocketAddr],
    timeout: Duration,
) -> Result<std::net::IpAddr, SendError> {
    if let [only] = addresses {
        return Ok(only.ip());
    }
    let each = timeout / 3;
    for a in addresses {
        let connect = tokio::net::TcpStream::connect(a);
        if matches!(tokio::time::timeout(each, connect).await, Ok(Ok(_))) {
            return Ok(a.ip());
        }
    }
    Err(SendError::retry(
        "SMTP error: no address of the server answers",
    ))
}

async fn transmit(
    s: &EmailSettings,
    password: Option<&str>,
    email: lettre::Message,
    timeout: Duration,
    reach: Reach,
) -> Result<String, SendError> {
    let host = s.host.trim();
    // Connect to the address that was checked, not to a second lookup of the
    // name. The certificate still has to be for the name.
    let server = match reach {
        Reach::Anywhere => host.to_owned(),
        Reach::Public => match invoker_egress::resolve(reach, host, s.port).await {
            Ok(found) => first_that_answers(&found, timeout).await?.to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(SendError::permanent(e.to_string()));
            }
            Err(e) => return Err(SendError::retry(format!("SMTP error: {e}"))),
        },
    };
    let tls = || {
        TlsParameters::new(host.to_owned())
            .map_err(|e| SendError::permanent(format!("SMTP setup: {e}")))
    };
    let tls = match s.tls {
        TlsMode::Tls => Tls::Wrapper(tls()?),
        TlsMode::Starttls => Tls::Required(tls()?),
        TlsMode::None => Tls::None,
    };
    let mut transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server)
        .tls(tls)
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
        // What the mail server said, usually with its queue number. Whether
        // the mail then reaches the mailbox is up to that server.
        Ok(r) => Ok(crate::truncate(
            &crate::one_line(&format!(
                "{} {}",
                r.code(),
                r.message().collect::<Vec<_>>().join(" ")
            )),
            300,
        )),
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

    #[test]
    fn every_mail_has_its_own_id() {
        let id = || {
            let m = headers(&settings(), &settings().to, "hello")
                .expect("headers")
                .body(String::new())
                .expect("mail");
            let raw = String::from_utf8(m.formatted()).expect("text");
            raw.lines()
                .find_map(|l| l.strip_prefix("Message-ID: ").map(str::to_owned))
                .expect("Message-ID")
        };
        let first = id();
        assert!(
            first.starts_with('<') && first.ends_with("@example.com>"),
            "{first}"
        );
        assert_ne!(first, id());
    }

    #[tokio::test]
    async fn a_dead_address_is_passed_over() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let alive = l.local_addr().expect("address");
        let dead = std::net::SocketAddr::new([127, 0, 0, 2].into(), alive.port());
        let wait = Duration::from_secs(3);
        let found = first_that_answers(&[dead, alive], wait).await;
        assert_eq!(found.expect("address"), alive.ip());
        assert!(first_that_answers(&[dead, dead], wait).await.is_err());
    }

    #[tokio::test]
    async fn a_customer_cannot_name_a_server_of_the_internal_network() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        for host in ["127.0.0.1", "localhost", "2130706433"] {
            let mut s = settings();
            s.host = host.into();
            s.port = l.local_addr().expect("address").port();
            s.tls = TlsMode::None;
            let email = headers(&s, &s.to, "Test")
                .expect("headers")
                .body(String::new())
                .expect("mail");
            let e = transmit(&s, None, email, Duration::from_secs(5), Reach::Public)
                .await
                .expect_err("refused");
            assert!(
                !e.retryable && e.message.contains("private network"),
                "{e:?}"
            );
        }
        let came = tokio::time::timeout(Duration::from_millis(100), l.accept()).await;
        assert!(came.is_err());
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
        let send = send_mail(
            &s,
            None,
            &to,
            mail,
            Duration::from_millis(200),
            Reach::Anywhere,
        );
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
