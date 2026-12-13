//! Configuration and packet handling shared by the client and its tests.
pub mod config;
mod datagram;
pub mod icmp;
pub mod l4;
pub mod packet;
pub mod proxy;
pub mod register;
#[cfg(test)]
mod test_peer;
pub mod tls;
pub mod transport;
pub mod tunnel;
