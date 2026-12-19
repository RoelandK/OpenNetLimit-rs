//! Named-pipe IPC server (`IPC/PipeServer.cs`), speaking the line protocol the CLI and UI use
//! on `\\.\pipe\OpenNetLimit`.

pub mod pipe_server;

pub use pipe_server::{
    PipeClientIsElevatedFn, PipeError, PipeHandle, PipeIdentifyClientFn, PipeServer,
    PipeServerHandle, MAX_REQUEST_LINE_LENGTH,
};
