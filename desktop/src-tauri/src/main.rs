#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Deserialize;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::{Manager, RunEvent};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Deserialize)]
struct SidecarHandshake {
    url: String,
}

struct SidecarGuard(Mutex<Option<Child>>);

impl SidecarGuard {
    fn shutdown(&self) {
        if let Ok(mut guard) = self.0.lock() {
            if let Some(mut child) = guard.take() {
                // Dropping stdin signals the Go engine to exit cleanly.
                let _ = child.stdin.take();
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn locate_engine_binary() -> Result<PathBuf, String> {
    let exe_dir = std::env::current_exe()
        .map_err(|e| format!("failed to locate current exe: {e}"))?
        .parent()
        .ok_or_else(|| "missing exe parent dir".to_string())?
        .to_path_buf();

    let candidates = [
        exe_dir.join("recamera-ota-engine.exe"),
        exe_dir.join("recamera-ota-engine"),
        exe_dir.join("binaries").join("recamera-ota-engine-x86_64-pc-windows-msvc.exe"),
        exe_dir.join("binaries").join("recamera-ota-engine"),
    ];

    for c in &candidates {
        if c.exists() {
            return Ok(c.clone());
        }
    }
    Err(format!(
        "Go engine sidecar binary not found next to {:?}",
        exe_dir
    ))
}

fn spawn_go_engine() -> Result<(Child, String), String> {
    let bin = locate_engine_binary()?;
    let mut cmd = Command::new(&bin);
    cmd.arg("--sidecar")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn Go engine {:?}: {e}", bin))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture Go engine stdout".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read Go engine handshake: {e}"))?;

    let hs: SidecarHandshake = serde_json::from_str(line.trim())
        .map_err(|e| format!("invalid Go engine handshake '{}': {e}", line.trim()))?;

    Ok((child, hs.url))
}

fn main() {
    let (child, engine_url) = spawn_go_engine().unwrap_or_else(|err| {
        eprintln!("Fatal: {err}");
        std::process::exit(1);
    });

    let parsed_url: url::Url = engine_url
        .parse()
        .expect("Go engine returned an invalid local URL");

    let app = tauri::Builder::default()
        .manage(SidecarGuard(Mutex::new(Some(child))))
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.navigate(parsed_url.clone());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building reCamera batch OTA desktop app");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
            let guard = app_handle.state::<SidecarGuard>();
            guard.shutdown();
        }
    });
}
