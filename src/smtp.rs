use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    StartTls,
    ImplicitTls,
    None,
}

impl SecurityMode {
    pub fn default_port(self) -> u16 {
        match self {
            Self::StartTls => 587,
            Self::ImplicitTls => 465,
            Self::None => 25,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::StartTls => "STARTTLS",
            Self::ImplicitTls => "TLS / SSL",
            Self::None => "None (Plain)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Auto,
    Plain,
    Login,
    None,
}

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: SecurityMode,
    pub allow_invalid_certs: bool,
    pub timeout_secs: u64,
    pub ehlo_domain: String,
    pub auth_mode: AuthMode,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct TestMessage {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct SmtpResponse {
    pub code: u16,
    pub lines: Vec<String>,
}

impl SmtpResponse {
    pub fn summary(&self) -> String {
        self.lines.join(" | ")
    }
}

enum Transport {
    Plain(BufReader<TcpStream>),
    Tls(BufReader<Box<StreamOwned<ClientConnection, TcpStream>>>),
}

impl Transport {
    fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read_line(buf),
            Self::Tls(r) => r.read_line(buf),
        }
    }

    fn write_all_and_flush(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(r) => {
                let s = r.get_mut();
                s.write_all(data)?;
                s.flush()
            }
            Self::Tls(r) => {
                let s = r.get_mut();
                s.write_all(data)?;
                s.flush()
            }
        }
    }

    fn upgrade_to_tls(
        self,
        tls_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<(Self, String), String> {
        let tcp = match self {
            Self::Plain(reader) => {
                if !reader.buffer().is_empty() {
                    return Err("Unexpected unread data before STARTTLS upgrade".into());
                }
                reader.into_inner()
            }
            Self::Tls(_) => return Err("Connection is already using TLS".into()),
        };

        wrap_tls(tcp, tls_config, server_name)
    }
}

fn wrap_tls(
    mut tcp: TcpStream,
    tls_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<(Transport, String), String> {
    let mut conn = ClientConnection::new(tls_config, server_name)
        .map_err(|e| format!("TLS setup error: {e}"))?;

    // Drive handshake explicitly so errors and cipher info are reported immediately.
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }

    let proto = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "Unknown".into());
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "Unknown".into());
    let info = format!("TLS established ({proto}, {cipher})");

    let stream = Box::new(StreamOwned::new(conn, tcp));
    Ok((Transport::Tls(BufReader::new(stream)), info))
}

#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            })
    }
}

fn build_tls_config(allow_invalid_certs: bool, log: &mut impl FnMut(String)) -> Arc<ClientConfig> {
    if allow_invalid_certs {
        log("[WARN] TLS certificate verification is DISABLED (accepting self-signed/invalid certs)".into());
        let cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification))
            .with_no_client_auth();
        return Arc::new(cfg);
    }

    let mut roots = RootCertStore::empty();

    // Load OS trust store first (important for internal/corporate CAs on servers).
    let native = rustls_native_certs::load_native_certs();
    let (native_added, _) = roots.add_parsable_certificates(native.certs);

    // Supplement with Mozilla root CAs so minimal Linux servers without ca-certificates still work.
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    log(format!(
        "[INFO] Loaded TLS trust store ({native_added} OS certs + bundled WebPKI roots)"
    ));

    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn read_response(transport: &mut Transport, log: &mut impl FnMut(String)) -> Result<SmtpResponse, String> {
    let mut lines = Vec::new();
    let final_code;

    loop {
        let mut raw = String::new();
        let n = transport
            .read_line(&mut raw)
            .map_err(|e| format!("Failed reading SMTP response: {e}"))?;
        if n == 0 {
            return Err("Connection closed unexpectedly by server".into());
        }

        let trimmed = raw.trim_end_matches(['\r', '\n']);
        log(format!("<<< {trimmed}"));

        if trimmed.len() < 3 {
            return Err(format!("Malformed SMTP response line: {trimmed}"));
        }

        let code: u16 = trimmed[..3]
            .parse()
            .map_err(|_| format!("Invalid SMTP status code in: {trimmed}"))?;
        lines.push(trimmed.to_string());

        let is_continued = trimmed.as_bytes().get(3) == Some(&b'-');
        if !is_continued {
            final_code = code;
            break;
        }
    }

    Ok(SmtpResponse {
        code: final_code,
        lines,
    })
}

fn send_command(
    transport: &mut Transport,
    cmd: &str,
    display_cmd: Option<&str>,
    log: &mut impl FnMut(String),
) -> Result<SmtpResponse, String> {
    let shown = display_cmd.unwrap_or(cmd);
    log(format!(">>> {shown}"));
    let wire = format!("{cmd}\r\n");
    transport
        .write_all_and_flush(wire.as_bytes())
        .map_err(|e| format!("Failed sending command '{shown}': {e}"))?;
    read_response(transport, log)
}

fn expect_code(resp: &SmtpResponse, expected: u16, step: &str) -> Result<(), String> {
    if resp.code == expected {
        Ok(())
    } else {
        Err(format!(
            "{step} failed (expected {expected}, got {}): {}",
            resp.code,
            resp.summary()
        ))
    }
}

fn parse_ehlo_capabilities(resp: &SmtpResponse) -> (bool, Vec<String>) {
    let mut has_starttls = false;
    let mut auth_mechs = Vec::new();

    for line in resp.lines.iter().skip(1) {
        let cap = line.get(4..).unwrap_or("").trim();
        let upper = cap.to_ascii_uppercase();
        if upper == "STARTTLS" {
            has_starttls = true;
        } else if let Some(rest) = upper
            .strip_prefix("AUTH ")
            .or_else(|| upper.strip_prefix("AUTH="))
        {
            for mech in rest.split_whitespace() {
                auth_mechs.push(mech.to_string());
            }
        }
    }

    (has_starttls, auth_mechs)
}

fn send_ehlo_or_helo(
    transport: &mut Transport,
    domain: &str,
    log: &mut impl FnMut(String),
) -> Result<SmtpResponse, String> {
    let resp = send_command(transport, &format!("EHLO {domain}"), None, log)?;
    if resp.code == 250 {
        return Ok(resp);
    }
    if resp.code == 500 || resp.code == 502 {
        log("[INFO] Server does not support EHLO; falling back to HELO".into());
        let helo = send_command(transport, &format!("HELO {domain}"), None, log)?;
        expect_code(&helo, 250, "HELO")?;
        return Ok(helo);
    }
    Err(format!(
        "EHLO failed (got {}): {}",
        resp.code,
        resp.summary()
    ))
}

fn authenticate(
    transport: &mut Transport,
    config: &SmtpConfig,
    advertised_mechs: &[String],
    log: &mut impl FnMut(String),
) -> Result<(), String> {
    let chosen = match config.auth_mode {
        AuthMode::None => return Ok(()),
        AuthMode::Auto => {
            if config.username.trim().is_empty() {
                log("[INFO] Skipping AUTH (no username provided)".into());
                return Ok(());
            }
            if advertised_mechs.iter().any(|m| m == "PLAIN") {
                AuthMode::Plain
            } else if advertised_mechs.iter().any(|m| m == "LOGIN") {
                AuthMode::Login
            } else {
                log("[WARN] Server did not advertise PLAIN or LOGIN; attempting AUTH PLAIN".into());
                AuthMode::Plain
            }
        }
        other => {
            if config.username.trim().is_empty() {
                return Err("Authentication is enabled but Username is empty".into());
            }
            other
        }
    };

    match chosen {
        AuthMode::Plain => {
            let payload = format!("\0{}\0{}", config.username, config.password);
            let encoded = BASE64.encode(payload.as_bytes());
            let resp = send_command(
                transport,
                &format!("AUTH PLAIN {encoded}"),
                Some("AUTH PLAIN <redacted>"),
                log,
            )?;
            expect_code(&resp, 235, "AUTH PLAIN")?;
            log("[OK] Authenticated via AUTH PLAIN".into());
            Ok(())
        }
        AuthMode::Login => {
            let r1 = send_command(transport, "AUTH LOGIN", None, log)?;
            expect_code(&r1, 334, "AUTH LOGIN")?;
            let user_b64 = BASE64.encode(config.username.as_bytes());
            let r2 = send_command(
                transport,
                &user_b64,
                Some(&format!("<base64 username: {}>", config.username)),
                log,
            )?;
            expect_code(&r2, 334, "AUTH LOGIN username")?;
            let pass_b64 = BASE64.encode(config.password.as_bytes());
            let r3 = send_command(transport, &pass_b64, Some("<base64 password redacted>"), log)?;
            expect_code(&r3, 235, "AUTH LOGIN password")?;
            log("[OK] Authenticated via AUTH LOGIN".into());
            Ok(())
        }
        AuthMode::Auto | AuthMode::None => Ok(()),
    }
}

fn connect_tcp(host: &str, port: u16, timeout: Duration, log: &mut impl FnMut(String)) -> Result<TcpStream, String> {
    let addr_str = format!("{host}:{port}");
    log(format!("[INFO] Resolving {addr_str}..."));
    let addrs: Vec<_> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{addr_str}': {e}"))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("No socket addresses resolved for '{addr_str}'"));
    }

    let mut last_err = None;
    for addr in addrs {
        log(format!("[INFO] Connecting to {addr} (timeout {}s)...", timeout.as_secs()));
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|e| format!("Failed setting read timeout: {e}"))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|e| format!("Failed setting write timeout: {e}"))?;
                log(format!("[OK] TCP connected to {addr}"));
                return Ok(stream);
            }
            Err(e) => {
                log(format!("[WARN] Failed connecting to {addr}: {e}"));
                last_err = Some(e);
            }
        }
    }

    Err(format!(
        "TCP connection failed for '{addr_str}': {}",
        last_err.map(|e| e.to_string()).unwrap_or_else(|| "unknown error".into())
    ))
}

fn sanitize_single_line(value: &str, field: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(format!("{field} must not contain newline characters"));
    }
    Ok(trimmed.to_string())
}

fn normalize_and_dot_stuff(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 16);
    for line in body.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

fn open_session(
    config: &SmtpConfig,
    log: &mut impl FnMut(String),
) -> Result<Transport, String> {
    let host = sanitize_single_line(&config.host, "Host")?;
    if host.is_empty() {
        return Err("Host is required".into());
    }
    if config.port == 0 {
        return Err("Port must be between 1 and 65535".into());
    }
    let ehlo_domain = {
        let d = sanitize_single_line(&config.ehlo_domain, "EHLO domain")?;
        if d.is_empty() { "localhost".to_string() } else { d }
    };
    let timeout = Duration::from_secs(config.timeout_secs.clamp(1, 300));

    let tcp = connect_tcp(&host, config.port, timeout, log)?;

    let mut transport = match config.security {
        SecurityMode::ImplicitTls => {
            let tls_cfg = build_tls_config(config.allow_invalid_certs, log);
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| format!("Invalid TLS server name: '{host}'"))?;
            let (t, info) = wrap_tls(tcp, tls_cfg, server_name)?;
            log(format!("[OK] {info}"));
            t
        }
        SecurityMode::StartTls | SecurityMode::None => Transport::Plain(BufReader::new(tcp)),
    };

    let banner = read_response(&mut transport, log)?;
    expect_code(&banner, 220, "Server greeting")?;

    let mut ehlo_resp = send_ehlo_or_helo(&mut transport, &ehlo_domain, log)?;
    let (has_starttls, mut auth_mechs) = parse_ehlo_capabilities(&ehlo_resp);

    if config.security == SecurityMode::StartTls {
        if !has_starttls {
            log("[WARN] Server did not advertise STARTTLS in EHLO; attempting anyway".into());
        }
        let stls = send_command(&mut transport, "STARTTLS", None, log)?;
        expect_code(&stls, 220, "STARTTLS")?;

        let tls_cfg = build_tls_config(config.allow_invalid_certs, log);
        let server_name = ServerName::try_from(host)
            .map_err(|_| "Invalid TLS server name".to_string())?;
        let (upgraded, info) = transport.upgrade_to_tls(tls_cfg, server_name)?;
        transport = upgraded;
        log(format!("[OK] {info}"));

        // RFC 3207 requires re-issuing EHLO after STARTTLS upgrade.
        ehlo_resp = send_ehlo_or_helo(&mut transport, &ehlo_domain, log)?;
        let (_, post_tls_mechs) = parse_ehlo_capabilities(&ehlo_resp);
        auth_mechs = post_tls_mechs;
    }

    authenticate(&mut transport, config, &auth_mechs, log)?;
    Ok(transport)
}

fn send_quit(transport: &mut Transport, log: &mut impl FnMut(String)) {
    let _ = send_command(transport, "QUIT", None, log);
}

pub fn test_connection(config: &SmtpConfig, mut log: impl FnMut(String)) -> Result<Duration, String> {
    let start = Instant::now();
    log(format!(
        "=== Testing SMTP connection ({}:{}, {}) ===",
        config.host.trim(),
        config.port,
        config.security.as_str()
    ));

    let mut transport = open_session(config, &mut log)?;
    send_quit(&mut transport, &mut log);

    let elapsed = start.elapsed();
    log(format!("[SUCCESS] Connection test passed in {} ms", elapsed.as_millis()));
    Ok(elapsed)
}

pub fn send_test_email(
    config: &SmtpConfig,
    message: &TestMessage,
    mut log: impl FnMut(String),
) -> Result<Duration, String> {
    let start = Instant::now();

    let from = sanitize_single_line(&message.from, "From")?;
    if from.is_empty() {
        return Err("From address is required to send a test email".into());
    }

    let recipients: Vec<String> = message
        .to
        .split(',')
        .map(|s| sanitize_single_line(s, "To"))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    if recipients.is_empty() {
        return Err("At least one To address is required to send a test email".into());
    }

    let subject = sanitize_single_line(&message.subject, "Subject")?;

    log(format!(
        "=== Sending test email ({}:{}, {}) ===",
        config.host.trim(),
        config.port,
        config.security.as_str()
    ));

    let mut transport = open_session(config, &mut log)?;

    let mail_from = send_command(&mut transport, &format!("MAIL FROM:<{from}>"), None, &mut log)?;
    expect_code(&mail_from, 250, "MAIL FROM")?;

    for rcpt in &recipients {
        let rcpt_resp = send_command(&mut transport, &format!("RCPT TO:<{rcpt}>"), None, &mut log)?;
        if rcpt_resp.code != 250 && rcpt_resp.code != 251 {
            return Err(format!(
                "RCPT TO <{rcpt}> failed (got {}): {}",
                rcpt_resp.code,
                rcpt_resp.summary()
            ));
        }
    }

    let data_resp = send_command(&mut transport, "DATA", None, &mut log)?;
    expect_code(&data_resp, 354, "DATA")?;

    let to_header = recipients.join(", ");
    let stuffed_body = normalize_and_dot_stuff(&message.body);
    let mime = format!(
        "From: {from}\r\n\
         To: {to_header}\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         X-Mailer: smtp-tester\r\n\
         \r\n\
         {stuffed_body}.\r\n"
    );

    log(format!(">>> <sending {} bytes of message data + '.'>", mime.len()));
    transport
        .write_all_and_flush(mime.as_bytes())
        .map_err(|e| format!("Failed sending message body: {e}"))?;

    let end_resp = read_response(&mut transport, &mut log)?;
    expect_code(&end_resp, 250, "Message acceptance")?;

    send_quit(&mut transport, &mut log);

    let elapsed = start.elapsed();
    log(format!(
        "[SUCCESS] Test email accepted by server in {} ms",
        elapsed.as_millis()
    ));
    Ok(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn dot_stuffing_normalizes_line_endings_and_escapes_leading_dots() {
        let input = "hello\n.leading\r\n..double\rnormal";
        let stuffed = normalize_and_dot_stuff(input);
        assert_eq!(stuffed, "hello\r\n..leading\r\n...double\r\nnormal\r\n");
    }

    #[test]
    fn rejects_header_injection() {
        assert!(sanitize_single_line("user@example.com\r\nBcc: evil@example.com", "From").is_err());
        assert_eq!(
            sanitize_single_line("  user@example.com  ", "From").unwrap(),
            "user@example.com"
        );
    }

    #[test]
    fn parses_ehlo_capabilities() {
        let resp = SmtpResponse {
            code: 250,
            lines: vec![
                "250-mail.example.com".into(),
                "250-STARTTLS".into(),
                "250-AUTH PLAIN LOGIN".into(),
                "250 8BITMIME".into(),
            ],
        };
        let (has_starttls, mechs) = parse_ehlo_capabilities(&resp);
        assert!(has_starttls);
        assert_eq!(mechs, vec!["PLAIN", "LOGIN"]);
    }

    #[test]
    fn loopback_connection_and_send_email_work() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;

            writeln!(writer, "220 mock.local ESMTP Ready\r").unwrap();

            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO test.local"));
            write!(
                writer,
                "250-mock.local\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 10485760\r\n"
            )
            .unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("AUTH PLAIN "));
            write!(writer, "235 2.7.0 Authentication successful\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "MAIL FROM:<sender@example.com>");
            write!(writer, "250 OK\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "RCPT TO:<a@example.com>");
            write!(writer, "250 OK\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "RCPT TO:<b@example.com>");
            write!(writer, "250 OK\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "DATA");
            write!(writer, "354 End data with <CR><LF>.<CR><LF>\r\n").unwrap();

            let mut body_received = String::new();
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == ".\r\n" {
                    break;
                }
                body_received.push_str(&line);
            }
            assert!(body_received.contains("Subject: Hello SMTP"));
            assert!(body_received.contains("..dot line\r\n"));
            write!(writer, "250 Queued\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "QUIT");
            write!(writer, "221 Bye\r\n").unwrap();
        });

        let config = SmtpConfig {
            host: "127.0.0.1".into(),
            port,
            security: SecurityMode::None,
            allow_invalid_certs: false,
            timeout_secs: 5,
            ehlo_domain: "test.local".into(),
            auth_mode: AuthMode::Auto,
            username: "admin".into(),
            password: "secret".into(),
        };
        let msg = TestMessage {
            from: "sender@example.com".into(),
            to: "a@example.com, b@example.com".into(),
            subject: "Hello SMTP".into(),
            body: "Test body\n.dot line".into(),
        };

        let mut logs = Vec::new();
        let res = send_test_email(&config, &msg, |l| logs.push(l));
        assert!(res.is_ok(), "Expected success, got: {res:?}");
        assert!(logs.iter().any(|l| l.contains("AUTH PLAIN <redacted>")));
        assert!(!logs.iter().any(|l| l.contains("secret")));

        server.join().unwrap();
    }

    #[test]
    fn loopback_auth_failure_returns_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;

            write!(writer, "220 mock.local ESMTP\r\n").unwrap();

            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            write!(writer, "250-mock.local\r\n250 AUTH LOGIN\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "AUTH LOGIN");
            write!(writer, "334 VXNlcm5hbWU6\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            write!(writer, "334 UGFzc3dvcmQ6\r\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            write!(writer, "535 5.7.8 Authentication credentials invalid\r\n").unwrap();
        });

        let config = SmtpConfig {
            host: "127.0.0.1".into(),
            port,
            security: SecurityMode::None,
            allow_invalid_certs: false,
            timeout_secs: 5,
            ehlo_domain: "localhost".into(),
            auth_mode: AuthMode::Auto,
            username: "baduser".into(),
            password: "badpassword".into(),
        };

        let mut logs = Vec::new();
        let err = test_connection(&config, |l| logs.push(l)).unwrap_err();
        assert!(err.contains("535"), "Unexpected error: {err}");
        assert!(!logs.iter().any(|l| l.contains("badpassword")));

        server.join().unwrap();
    }
}
