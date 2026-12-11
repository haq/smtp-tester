#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod smtp;
mod ui;

fn main() {
    // Install the default aws-lc-rs crypto provider as intended by rustls 0.23.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    ui::run();
}
