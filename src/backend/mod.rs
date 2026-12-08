//! Backend interface: the UI sends [`Cmd`]s and receives [`Ev`]s.
//! [`client`] talks to network-daemon over its Unix socket (JSON lines of
//! these same types, defined in [`crate::proto`]); [`demo`] fakes it.

pub mod client;
pub mod demo;
pub mod form;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

pub use crate::proto::{model, val, Cmd, Ev, SecretRequest, SOCKET};

pub struct Handle {
    pub tx: UnboundedSender<Cmd>,
    pub rx: UnboundedReceiver<Ev>,
}
