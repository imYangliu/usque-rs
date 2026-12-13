//! Configuration and packet handling shared by the client and its tests.
pub mod config;
mod datagram;
pub mod icmp;
pub mod packet;
pub mod register;
#[cfg(test)]
mod test_peer;
pub mod tls;
pub mod transport;
pub mod tunnel;
