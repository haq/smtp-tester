use std::thread;

use fltk::{
    app,
    button::{Button, CheckButton},
    enums::{Align, Color, Font, FrameType},
    frame::Frame,
    group::Flex,
    input::{Input, IntInput, SecretInput},
    menu::Choice,
    prelude::*,
    text::{TextBuffer, TextDisplay, WrapMode},
    window::Window,
};

use crate::smtp::{self, AuthMode, SecurityMode, SmtpConfig, TestMessage};

const LABEL_WIDTH: i32 = 90;
const ROW_HEIGHT: i32 = 26;
const CHECK_HEIGHT: i32 = 22;
const CARD_MARGIN: i32 = 8;
const CARD_SPACING: i32 = 5;

#[derive(Debug, Clone)]
enum UiMessage {
    SecurityChanged,
    AuthToggled,
    TestConnection,
    SendTestEmail,
    CopyLog,
    ClearLog,
    LogLine(String),
    Finished { ok: bool, summary: String },
}

fn field_label(text: &str) -> Frame {
    let mut f = Frame::default().with_label(text);
    f.set_align(Align::Inside | Align::Right);
    f.set_label_size(14);
    f
}

fn step_heading(text: &str) -> Frame {
    let mut f = Frame::default().with_label(text);
    f.set_align(Align::Inside | Align::Left);
    f.set_label_font(Font::HelveticaBold);
    f.set_label_size(14);
    f.set_label_color(Color::from_rgb(31, 41, 55));
    f
}

fn begin_card() -> Flex {
    let mut card = Flex::default().column();
    card.set_frame(FrameType::BorderBox);
    card.set_color(Color::White);
    card.set_margin(CARD_MARGIN);
    card.set_spacing(CARD_SPACING);
    card
}

fn selected_security(choice: &Choice) -> SecurityMode {
    match choice.value() {
        0 => SecurityMode::StartTls,
        1 => SecurityMode::ImplicitTls,
        _ => SecurityMode::None,
    }
}

pub fn run() {
    let app = app::App::default().with_scheme(app::Scheme::Gtk);
    app::background(238, 240, 243);
    app::background2(255, 255, 255);
    app::foreground(20, 24, 31);
    app::set_visible_focus(false);
    app::set_font_size(14);

    let (sender, receiver) = app::channel::<UiMessage>();

    let mut win = Window::default()
        .with_size(620, 680)
        .center_screen()
        .with_label("SMTP Tester");
    win.make_resizable(true);
    win.size_range(520, 620, 0, 0);

    let mut root = Flex::default_fill().column();
    root.set_margin(10);
    root.set_spacing(6);

    // ── 1. SMTP Server ───────────────────────────────────────────────────────
    let hdr_server = step_heading("1. SMTP Server");
    root.fixed(&hdr_server, 18);

    let mut card_server = begin_card();

    let mut row_host = Flex::default().row();
    row_host.set_spacing(8);
    let lbl_host = field_label("Server:");
    row_host.fixed(&lbl_host, LABEL_WIDTH);
    let mut host_input = Input::default();
    host_input.set_value("localhost");

    let lbl_port = field_label("Port:");
    row_host.fixed(&lbl_port, 44);
    let mut port_input = IntInput::default();
    port_input.set_value("587");
    row_host.fixed(&port_input, 72);
    row_host.end();
    card_server.fixed(&row_host, ROW_HEIGHT);

    let mut row_sec = Flex::default().row();
    row_sec.set_spacing(8);
    let lbl_sec = field_label("Encryption:");
    row_sec.fixed(&lbl_sec, LABEL_WIDTH);
    let mut security_choice = Choice::default();
    security_choice.add_choice("STARTTLS (Port 587)|SSL / TLS (Port 465)|None / Unencrypted (Port 25)");
    security_choice.set_value(0);
    security_choice.emit(sender, UiMessage::SecurityChanged);
    row_sec.end();
    card_server.fixed(&row_sec, ROW_HEIGHT);

    let mut row_cert = Flex::default().row();
    row_cert.set_spacing(8);
    let spacer_cert = Frame::default();
    row_cert.fixed(&spacer_cert, LABEL_WIDTH);
    let mut allow_invalid_certs =
        CheckButton::default().with_label("Ignore SSL/TLS certificate errors (self-signed)");
    allow_invalid_certs.set_label_size(13);
    row_cert.end();
    card_server.fixed(&row_cert, CHECK_HEIGHT);

    card_server.end();
    root.fixed(
        &card_server,
        CARD_MARGIN * 2 + ROW_HEIGHT * 2 + CHECK_HEIGHT + CARD_SPACING * 2,
    );

    // ── 2. Login (Optional) ──────────────────────────────────────────────────
    let hdr_login = step_heading("2. Login (Optional)");
    root.fixed(&hdr_login, 18);

    let mut card_login = begin_card();

    let mut row_use_auth = Flex::default().row();
    row_use_auth.set_spacing(8);
    let spacer_auth = Frame::default();
    row_use_auth.fixed(&spacer_auth, LABEL_WIDTH);
    let mut use_auth = CheckButton::default().with_label("Server requires username & password");
    use_auth.set_label_size(13);
    use_auth.emit(sender, UiMessage::AuthToggled);
    row_use_auth.end();
    card_login.fixed(&row_use_auth, CHECK_HEIGHT);

    let mut row_user = Flex::default().row();
    row_user.set_spacing(8);
    let lbl_user = field_label("Username:");
    row_user.fixed(&lbl_user, LABEL_WIDTH);
    let mut user_input = Input::default();
    user_input.deactivate();
    row_user.end();
    card_login.fixed(&row_user, ROW_HEIGHT);

    let mut row_pass = Flex::default().row();
    row_pass.set_spacing(8);
    let lbl_pass = field_label("Password:");
    row_pass.fixed(&lbl_pass, LABEL_WIDTH);
    let mut pass_input = SecretInput::default();
    pass_input.deactivate();
    row_pass.end();
    card_login.fixed(&row_pass, ROW_HEIGHT);

    card_login.end();
    root.fixed(
        &card_login,
        CARD_MARGIN * 2 + CHECK_HEIGHT + ROW_HEIGHT * 2 + CARD_SPACING * 2,
    );

    // ── 3. Test Email ────────────────────────────────────────────────────────
    let hdr_email = step_heading("3. Test Email (only needed for Send Test Email)");
    root.fixed(&hdr_email, 18);

    let mut card_email = begin_card();

    let mut row_from = Flex::default().row();
    row_from.set_spacing(8);
    let lbl_from = field_label("From:");
    row_from.fixed(&lbl_from, LABEL_WIDTH);
    let from_input = Input::default();
    row_from.end();
    card_email.fixed(&row_from, ROW_HEIGHT);

    let mut row_to = Flex::default().row();
    row_to.set_spacing(8);
    let lbl_to = field_label("To:");
    row_to.fixed(&lbl_to, LABEL_WIDTH);
    let to_input = Input::default();
    row_to.end();
    card_email.fixed(&row_to, ROW_HEIGHT);

    let mut row_subj = Flex::default().row();
    row_subj.set_spacing(8);
    let lbl_subj = field_label("Subject:");
    row_subj.fixed(&lbl_subj, LABEL_WIDTH);
    let mut subject_input = Input::default();
    subject_input.set_value("SMTP Test");
    row_subj.end();
    card_email.fixed(&row_subj, ROW_HEIGHT);

    let mut row_body = Flex::default().row();
    row_body.set_spacing(8);
    let lbl_body = field_label("Message:");
    row_body.fixed(&lbl_body, LABEL_WIDTH);
    let mut body_input = Input::default();
    body_input.set_value("This is a test email from SMTP Tester.");
    row_body.end();
    card_email.fixed(&row_body, ROW_HEIGHT);

    card_email.end();
    root.fixed(
        &card_email,
        CARD_MARGIN * 2 + ROW_HEIGHT * 4 + CARD_SPACING * 3,
    );

    // ── Primary Action Buttons ───────────────────────────────────────────────
    let mut row_actions = Flex::default().row();
    row_actions.set_spacing(10);

    let mut btn_test = Button::default().with_label("Test Connection");
    btn_test.set_color(Color::from_rgb(37, 99, 235));
    btn_test.set_label_color(Color::White);
    btn_test.set_label_font(Font::HelveticaBold);
    btn_test.set_label_size(14);
    btn_test.emit(sender, UiMessage::TestConnection);

    let mut btn_send = Button::default().with_label("Send Test Email");
    btn_send.set_color(Color::from_rgb(22, 163, 74));
    btn_send.set_label_color(Color::White);
    btn_send.set_label_font(Font::HelveticaBold);
    btn_send.set_label_size(14);
    btn_send.emit(sender, UiMessage::SendTestEmail);

    row_actions.end();
    root.fixed(&row_actions, 36);

    // ── 4. Output Log ────────────────────────────────────────────────────────
    let mut row_log_hdr = Flex::default().row();
    row_log_hdr.set_spacing(6);
    step_heading("4. Output Log");

    let mut btn_copy = Button::default().with_label("Copy Log");
    btn_copy.set_label_size(13);
    btn_copy.emit(sender, UiMessage::CopyLog);
    row_log_hdr.fixed(&btn_copy, 86);

    let mut btn_clear = Button::default().with_label("Clear");
    btn_clear.set_label_size(13);
    btn_clear.emit(sender, UiMessage::ClearLog);
    row_log_hdr.fixed(&btn_clear, 70);
    row_log_hdr.end();
    root.fixed(&row_log_hdr, 26);

    let mut log_buf = TextBuffer::default();
    log_buf.set_text(
        "Ready. Enter your SMTP server above, then click Test Connection or Send Test Email.\n",
    );

    let mut log_display = TextDisplay::default();
    log_display.set_buffer(log_buf.clone());
    log_display.set_text_font(Font::Courier);
    log_display.set_text_size(13);
    log_display.set_color(Color::White);
    log_display.set_text_color(Color::from_rgb(17, 24, 39));
    log_display.set_frame(FrameType::DownBox);
    log_display.wrap_mode(WrapMode::AtBounds, 0);

    // ── Status Bar ───────────────────────────────────────────────────────────
    let mut status_bar = Frame::default().with_label(" READY");
    status_bar.set_align(Align::Inside | Align::Left);
    status_bar.set_frame(FrameType::BorderBox);
    status_bar.set_color(Color::from_rgb(226, 232, 240));
    status_bar.set_label_color(Color::from_rgb(30, 41, 59));
    status_bar.set_label_font(Font::HelveticaBold);
    status_bar.set_label_size(13);
    root.fixed(&status_bar, 30);

    root.end();
    win.end();
    win.show();

    let mut is_running = false;
    let mut has_run = false;

    while app.wait() {
        if let Some(msg) = receiver.recv() {
            match msg {
                UiMessage::SecurityChanged => {
                    let current_port = port_input.value().trim().to_string();
                    if matches!(current_port.as_str(), "" | "25" | "465" | "587") {
                        let new_port = selected_security(&security_choice).default_port();
                        port_input.set_value(&new_port.to_string());
                    }
                }
                UiMessage::AuthToggled => {
                    if use_auth.is_checked() {
                        user_input.activate();
                        pass_input.activate();
                    } else {
                        user_input.deactivate();
                        pass_input.deactivate();
                    }
                }
                UiMessage::CopyLog => {
                    let text = log_buf.text();
                    app::copy(&text);
                    status_bar.set_color(Color::from_rgb(219, 234, 254));
                    status_bar.set_label_color(Color::from_rgb(30, 64, 175));
                    status_bar.set_label(" Copied output log to clipboard");
                    status_bar.redraw();
                }
                UiMessage::ClearLog => {
                    log_buf.set_text("");
                    has_run = true;
                    if !is_running {
                        status_bar.set_color(Color::from_rgb(226, 232, 240));
                        status_bar.set_label_color(Color::from_rgb(30, 41, 59));
                        status_bar.set_label(" READY");
                        status_bar.redraw();
                    }
                }
                UiMessage::LogLine(line) => {
                    log_buf.append(&line);
                    log_buf.append("\n");
                    log_display.set_insert_position(log_buf.length());
                    log_display.show_insert_position();
                }
                UiMessage::Finished { ok, summary } => {
                    is_running = false;
                    btn_test.activate();
                    btn_send.activate();
                    if ok {
                        status_bar.set_color(Color::from_rgb(220, 252, 231));
                        status_bar.set_label_color(Color::from_rgb(22, 101, 52));
                        status_bar.set_label(&format!(" PASS — {summary}"));
                    } else {
                        status_bar.set_color(Color::from_rgb(254, 226, 226));
                        status_bar.set_label_color(Color::from_rgb(153, 27, 27));
                        status_bar.set_label(&format!(" FAIL — {summary}"));
                    }
                    status_bar.redraw();
                }
                UiMessage::TestConnection | UiMessage::SendTestEmail if is_running => {}
                action @ (UiMessage::TestConnection | UiMessage::SendTestEmail) => {
                    let port: u16 = match port_input.value().trim().parse() {
                        Ok(p) if p > 0 => p,
                        _ => {
                            sender.send(UiMessage::Finished {
                                ok: false,
                                summary: "Port must be a number between 1 and 65535".into(),
                            });
                            continue;
                        }
                    };

                    let auth_mode = if use_auth.is_checked() {
                        AuthMode::Auto
                    } else {
                        AuthMode::None
                    };

                    if use_auth.is_checked() && user_input.value().trim().is_empty() {
                        sender.send(UiMessage::Finished {
                            ok: false,
                            summary: "Enter a Username or uncheck 'Server requires username & password'".into(),
                        });
                        continue;
                    }

                    let config = SmtpConfig {
                        host: host_input.value(),
                        port,
                        security: selected_security(&security_choice),
                        allow_invalid_certs: allow_invalid_certs.is_checked(),
                        timeout_secs: 15,
                        ehlo_domain: "localhost".into(),
                        auth_mode,
                        username: user_input.value(),
                        password: pass_input.value(),
                    };

                    let message = TestMessage {
                        from: from_input.value(),
                        to: to_input.value(),
                        subject: subject_input.value(),
                        body: body_input.value(),
                    };

                    is_running = true;
                    btn_test.deactivate();
                    btn_send.deactivate();
                    if !has_run {
                        log_buf.set_text("");
                        has_run = true;
                    } else if log_buf.length() > 0 {
                        log_buf.append("\n");
                    }

                    let send_email = matches!(action, UiMessage::SendTestEmail);
                    status_bar.set_color(Color::from_rgb(254, 249, 195));
                    status_bar.set_label_color(Color::from_rgb(133, 77, 14));
                    status_bar.set_label(if send_email {
                        " Sending test email..."
                    } else {
                        " Testing connection..."
                    });
                    status_bar.redraw();

                    let tx = sender;
                    thread::spawn(move || {
                        let result = if send_email {
                            smtp::send_test_email(&config, &message, |line| {
                                tx.send(UiMessage::LogLine(line));
                            })
                        } else {
                            smtp::test_connection(&config, |line| {
                                tx.send(UiMessage::LogLine(line));
                            })
                        };

                        match result {
                            Ok(elapsed) => {
                                let summary = if send_email {
                                    format!("Email accepted in {} ms", elapsed.as_millis())
                                } else {
                                    format!("Connected in {} ms", elapsed.as_millis())
                                };
                                tx.send(UiMessage::Finished { ok: true, summary });
                            }
                            Err(err) => {
                                tx.send(UiMessage::LogLine(format!("[ERROR] {err}")));
                                tx.send(UiMessage::Finished {
                                    ok: false,
                                    summary: err,
                                });
                            }
                        }
                    });
                }
            }
        }
    }
}
