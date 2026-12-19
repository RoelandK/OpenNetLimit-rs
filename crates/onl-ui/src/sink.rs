//! The one-command-in, one-line-out interface shared by the pipe client and the demo service.

/// Sends one command line and returns the reply line, or `None` when the backend is unreachable.
pub trait CommandSink {
    fn send(&mut self, command: &str) -> Option<String>;
}

impl CommandSink for crate::pipe_client::PipeClient {
    fn send(&mut self, command: &str) -> Option<String> {
        self.send_command(command)
    }
}
