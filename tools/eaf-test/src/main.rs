#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eaf_core::{archiver::Archiver, traversal::scan_path};
use slint::SharedString;
use std::error::Error;
use std::path::PathBuf;

slint::include_modules!();

fn main() -> Result<(), Box<dyn Error>> {
    let ui = AppWindow::new()?;

    let create_handle = ui.as_weak();
    ui.on_create_archive(move |source, archive| {
        let result = create_archive(source.as_str(), archive.as_str());
        if let Some(ui) = create_handle.upgrade() {
            ui.set_status(SharedString::from(result));
        }
    });

    let verify_handle = ui.as_weak();
    ui.on_verify_archive(move |archive| {
        let result = verify_archive(archive.as_str());
        if let Some(ui) = verify_handle.upgrade() {
            ui.set_status(SharedString::from(result));
        }
    });

    let extract_handle = ui.as_weak();
    ui.on_extract_archive(move |archive, destination| {
        let result = extract_archive(archive.as_str(), destination.as_str());
        if let Some(ui) = extract_handle.upgrade() {
            ui.set_status(SharedString::from(result));
        }
    });

    ui.run()?;
    Ok(())
}

fn create_archive(source: &str, archive: &str) -> String {
    let source = PathBuf::from(source);
    let archive = PathBuf::from(archive);
    match scan_path(&source).and_then(|items| Archiver::new(&archive).archive(&items)) {
        Ok(()) => format!("Created {}", archive.display()),
        Err(error) => format!("Create failed: {error}"),
    }
}

fn verify_archive(archive: &str) -> String {
    let archive = PathBuf::from(archive);
    match Archiver::new(&archive).verify() {
        Ok(report) => format!("Verified {} files", report.files_verified),
        Err(error) => format!("Verify failed: {error}"),
    }
}

fn extract_archive(archive: &str, destination: &str) -> String {
    let archive = PathBuf::from(archive);
    let destination = PathBuf::from(destination);
    match Archiver::new(&archive).extract_all(&destination) {
        Ok(()) => format!("Extracted to {}", destination.display()),
        Err(error) => format!("Extract failed: {error}"),
    }
}
