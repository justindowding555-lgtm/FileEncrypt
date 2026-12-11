// Fuzz builds expose only in-memory probes; application orchestration is unused.
#![cfg_attr(fuzzing, allow(dead_code))]

mod archive;
mod archive_read;
mod commands;
mod crypto;
mod deletion;
mod emergency;
mod file_guard;
mod file_picker;
mod file_selection;
mod folder_index;
mod folder_notifications;
#[cfg(fuzzing)]
pub mod fuzz_support;
#[cfg(all(test, target_os = "linux"))]
mod gtk_dependency_tests;
mod key_file;
mod key_monitor;
mod key_protection;
mod operation;
mod publication;
mod sandbox;
mod source;
mod stream_hash;
#[cfg(test)]
mod test_support;
mod update_cache;
mod verification;

/// Parse an in-memory archive with the same checks used for files selected in the app.
/// This entry point also lets the fuzz target exercise the parser without disk I/O.
pub fn inspect_zip_bytes(bytes: &[u8]) -> Result<usize, String> {
    archive_read::entries_from_reader(&mut std::io::Cursor::new(bytes))
        .map(|entries| entries.len())
        .map_err(|err| err.to_string())
}

#[cfg(not(fuzzing))]
use tauri::Manager;

#[cfg(not(fuzzing))]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let context = tauri::generate_context!();
    #[cfg(windows)]
    let context = {
        let mut context = context;
        // WebView2 applies zoom settings at the next top-level navigation.
        // Enable input before the first navigation; the sandbox bridge keeps
        // the page at 1x and forwards zoom only to a visible image or video.
        if let Some(window) = context
            .config_mut()
            .app
            .windows
            .iter_mut()
            .find(|window| window.label == "main")
        {
            window.zoom_hotkeys_enabled = true;
        }
        context
    };
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(commands::AppState::default())
        .manage(file_selection::SelectionStore::default())
        .manage(verification::VerificationState::default())
        .manage(folder_index::FolderIndex::default())
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let state = window.state::<commands::AppState>();
                    if !state.shutting_down.load(std::sync::atomic::Ordering::Acquire)
                        || !commands::shutdown_ready(&state) { api.prevent_close(); }
                }
            }
            if matches!(event, tauri::WindowEvent::Destroyed) {
                sandbox::preview_closed(window.app_handle(), window.label());
            }
            if window.label() == "main" && matches!(event, tauri::WindowEvent::Destroyed) {
                window.state::<folder_index::FolderIndex>().stop();
                commands::clear_key_on_close(window.state::<commands::AppState>().inner());
            }
        })
        .setup(|app| {
            app.state::<folder_index::FolderIndex>()
                .restore(app.handle());
            key_protection::restore(app.handle(), app.state::<commands::AppState>().inner())?;
            emergency::restore(app.handle(), app.state::<commands::AppState>().inner())?;
            commands::restore_saved_key(app.handle(), app.state::<commands::AppState>().inner());
            key_protection::resume_setup(app.handle(), app.state::<commands::AppState>().inner());
            emergency::start_shortcuts(app.handle().clone());
            commands::start_key_monitor(app.handle().clone());
            sandbox::start_monitor(app.handle().clone());
            Ok(())
        })
        .invoke_handler({
            let handler: Box<dyn Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync> = Box::new(tauri::generate_handler![
            commands::get_status,
            commands::recheck_key_file,
            emergency::emergency_lock,
            emergency::emergency_unlock,
            emergency::arm_emergency_deletion,
            key_protection::prepare_key_protection,
            key_protection::prepare_first_run,
            key_protection::commit_key_protection,
            key_protection::cancel_key_protection,
            commands::pick_input_files,
            commands::pick_input_folder,
            commands::expand_dropped_paths,
            file_picker::browse_file_picker,
            file_picker::classify_file_picker_archives,
            file_picker::classify_file_picker_folders,
            file_picker::warm_file_picker_folders,
            file_picker::refresh_file_picker_index,
            file_picker::read_file_picker_names,
            file_selection::begin_selection_session,
            file_selection::remember_selected_files,
            file_selection::restore_selected_files,
            file_selection::get_selected_file_metadata,
            verification::verify_selected_files,
            commands::pick_save_path,
            commands::pick_output_dir,
            commands::set_output_dir,
            commands::generate_key,
            commands::save_typed_key,
            commands::use_typed_key,
            commands::load_key,
            commands::browse_key,
            commands::backup_key,
            commands::check_key_backup,
            commands::unload_key,
            commands::preview_job,
            commands::run_job,
            commands::cancel_job,
            commands::retry_deletion,
            commands::check_pending_deletions,
            commands::rotate_key,
            commands::check_for_updates,
            commands::get_downloaded_update,
            commands::download_update,
            commands::install_update,
            commands::cancel_update,
            commands::prepare_shutdown,
            sandbox::open_sandbox,
            sandbox::read_sandbox_file,
            sandbox::check_sandbox,
            sandbox::check_sandbox_preview,
            sandbox::close_sandbox,
            sandbox::open_sandbox_preview,
            sandbox::open_inline_sandbox_preview,
            sandbox::sandbox_preview_info,
            sandbox::read_sandbox_preview,
            sandbox::cancel_sandbox_preview_read,
            sandbox::navigate_sandbox_preview,
            sandbox::close_sandbox_preview,
            sandbox::begin_inline_pinch_session,
            sandbox::set_inline_preview_pinch,
            ]);
            move |invoke: tauri::ipc::Invoke<tauri::Wry>| {
                if !command_allowed(invoke.message.webview_ref().label(), invoke.message.command()) {
                    invoke.resolver.reject("This command is available only from its authorized window.");
                    return true;
                }
                let state = invoke.message.webview_ref().state::<commands::AppState>();
                if state.update_preparing.load(std::sync::atomic::Ordering::Acquire)
                    && !matches!(invoke.message.command(), "get_status" | "cancel_update" | "cancel_job" | "prepare_shutdown") {
                    invoke.resolver.reject("Update installation is waiting for file cleanup. Please wait.");
                    return true;
                }
                if state.shutting_down.load(std::sync::atomic::Ordering::Acquire)
                    && !matches!(invoke.message.command(), "prepare_shutdown" | "get_status" | "cancel_job" | "cancel_update" | "begin_selection_session" | "remember_selected_files") {
                    invoke.resolver.reject("Shutdown is waiting for file cleanup. Close the window again when cleanup finishes.");
                    return true;
                }
                handler(invoke)
            }
        })
        .build(context)
        .expect("error while building FileEncrypt")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = &event {
                commands::request_shutdown(app.state::<commands::AppState>().inner());
                if !commands::shutdown_ready(app.state::<commands::AppState>().inner()) {
                    api.prevent_exit();
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        match commands::prepare_shutdown(app.clone()).await {
                            Ok(()) => app.exit(0),
                            Err(error) => { use tauri::Emitter; let _ = app.emit("shutdown-waiting", error); }
                        }
                    });
                }
            }
            if matches!(event, tauri::RunEvent::Exit) {
                app.state::<folder_index::FolderIndex>().stop();
                commands::clear_key_on_close(app.state::<commands::AppState>().inner());
            }
        });
}

fn command_allowed(label: &str, command: &str) -> bool {
    label == "main"
        || (label.starts_with("sandbox-preview-")
            && matches!(
                command,
                "sandbox_preview_info"
                    | "check_sandbox_preview"
                    | "read_sandbox_preview"
                    | "cancel_sandbox_preview_read"
                    | "navigate_sandbox_preview"
                    | "close_sandbox_preview"
            ))
}
#[cfg(test)]
mod authorization_tests {
    use super::command_allowed;
    #[test]
    fn previews_cannot_invoke_key_jobs_or_raw_sandbox_commands() {
        for command in [
            "generate_key",
            "run_job",
            "rotate_key",
            "read_sandbox_file",
            "check_sandbox",
            "emergency_unlock",
            "prepare_first_run",
            "install_update",
            "download_update",
            "get_downloaded_update",
            "begin_selection_session",
        ] {
            assert!(command_allowed("main", command));
            assert!(!command_allowed("sandbox-preview-1-1-1", command));
            assert!(!command_allowed("unknown", command));
        }
        assert!(command_allowed(
            "sandbox-preview-1-1-1",
            "read_sandbox_preview"
        ));
        assert!(!command_allowed("unknown", "read_sandbox_preview"));
        assert!(command_allowed("main", "set_inline_preview_pinch"));
        assert!(!command_allowed(
            "sandbox-preview-1-1-1",
            "set_inline_preview_pinch"
        ));
    }

    #[test]
    fn every_private_preview_command_has_its_window_scoped_authorization() {
        let source = include_str!("../../src/sandbox-preview.js");
        for tail in source.split("previewInvoke(\"").skip(1) {
            let command = tail.split('"').next().unwrap();
            let inline_only = matches!(
                command,
                "begin_inline_pinch_session" | "set_inline_preview_pinch"
            );
            assert!(command_allowed("main", command));
            assert_eq!(
                command_allowed("sandbox-preview-1-1-1", command),
                !inline_only,
                "Unexpected separate-preview authorization for {command}"
            );
            assert!(!command_allowed("unknown", command));
        }
        for command in ["navigate_sandbox_preview", "sandbox_preview_info"] {
            assert!(command_allowed("sandbox-preview-1-1-1", command));
        }
    }
}
