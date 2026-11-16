//! The two hub messages the proxy decodes: the frame's envelope and the join notice whose shard address it rewrites.
//! Hand-written from what the traffic shows; every other field of a message passes through untouched.

/// The payload of a hub frame: a key naming the message, its protobuf bytes and an id.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Envelope {
    #[prost(string, required, tag = "1")]
    pub key: String,
    #[prost(bytes = "vec", required, tag = "2")]
    pub payload: Vec<u8>,
    #[prost(uint64, required, tag = "3")]
    pub id: u64,
}

/// The join notice (`smsg_do_join_instance`): where the client is sent to play.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MatchMakerUpdate {
    #[prost(string, tag = "1")]
    pub group_id: String,
    #[prost(int32, tag = "2")]
    pub status: i32,
    #[prost(string, tag = "3")]
    pub game_ip: String,
    #[prost(int32, tag = "4")]
    pub game_port: i32,
    #[prost(uint64, tag = "5")]
    pub game_location: u64,
    #[prost(message, repeated, tag = "6")]
    pub server_ports: Vec<ServerPortInfo>,
    #[prost(string, tag = "7")]
    pub target_shard_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerPortInfo {
    #[prost(int32, tag = "1")]
    pub port: i32,
    #[prost(int32, tag = "2")]
    pub usage: i32,
}
