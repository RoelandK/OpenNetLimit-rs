//! OpenNetLimit Windows service binary (`onl-service`).
//!
//! Started by the Service Control Manager as the `OpenNetLimit` service, or with `--console`
//! (also `-c`) to run in the foreground until Ctrl+C.

fn main() {
    onl_service::logging::init();
    let force_console = std::env::args()
        .skip(1)
        .any(|arg| arg == "--console" || arg == "-c" || arg.eq_ignore_ascii_case("console"));
    if force_console {
        onl_service::windows_service::run_console();
        return;
    }
    if onl_service::windows_service::run_dispatcher() {
        return;
    }
    onl_service::windows_service::run_console();
}
