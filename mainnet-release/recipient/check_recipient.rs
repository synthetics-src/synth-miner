//! Validate the public destination without accepting a value on the command line.
#[path = "../channel.rs"]
mod channel;
mod recipient;
use sha2::{Digest,Sha256};
fn main(){
    channel::serve(512,|data| {
        recipient::recipient(std::str::from_utf8(data)?)?;
        Ok(serde_json::json!({"address_sha256":hex::encode(Sha256::digest(data))}))
    })
}
