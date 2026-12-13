//! Configuration and packet handling shared by the client and its tests.
pub mod config;
mod datagram;
pub mod hooks;
pub mod icmp;
#[cfg(feature = "l4")]
pub mod l4;
#[cfg(feature = "netstack")]
pub mod netstack;
pub mod packet;
#[cfg(feature = "l4")]
pub mod proxy;
#[cfg(feature = "registration")]
pub mod register;
#[cfg(test)]
mod test_peer;
pub mod tls;
pub mod transport;
pub mod tunnel;
