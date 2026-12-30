//! Host side of each command: one request, one reply, decoded for main.
//! Replies are checked strictly: during an attack the other end may not be our board.

use crate::link::{readReply, sendFrame, LinkError};
use std::io::{Read, Write};
use toybl_format::protocol::{
    decodeList, Command, Status, LIST_PAYLOAD_SIZE, MAX_PAYLOAD, PING_MAGIC, PING_PAYLOAD_SIZE,
};
use toybl_format::{IMAGE_SIZE, MAX_IMAGES};

/// `reply` is MAX_PAYLOAD to fit any length the header may claim.
fn exchange(
    port: &mut (impl Read + Write),
    command: Command,
    request: &[u8],
    reply: &mut [u8; MAX_PAYLOAD],
) -> Result<(Status, usize), LinkError> {
    sendFrame(port, command as u8, request)?;
    readReply(port, reply)
}

/// Returns the board's FORMAT_VERSION.
pub fn ping(port: &mut (impl Read + Write)) -> Result<u16, LinkError> {
    let mut reply = [0u8; MAX_PAYLOAD];
    let (status, length) = exchange(port, Command::Ping, &[], &mut reply)?;
    if status != Status::Ok || length != PING_PAYLOAD_SIZE || reply[..4] != PING_MAGIC {
        return Err(LinkError::UnexpectedReply);
    }
    Ok(u16::from_le_bytes([reply[4], reply[5]]))
}

/// Returns the installed version of each image ID, None if empty.
pub fn list(port: &mut (impl Read + Write)) -> Result<[Option<u32>; MAX_IMAGES as usize], LinkError> {
    let mut reply = [0u8; MAX_PAYLOAD];
    let (status, length) = exchange(port, Command::List, &[], &mut reply)?;
    if status != Status::Ok || length != LIST_PAYLOAD_SIZE {
        return Err(LinkError::UnexpectedReply);
    }
    let listBytes: &[u8; LIST_PAYLOAD_SIZE] = reply[..LIST_PAYLOAD_SIZE].try_into().unwrap();
    Ok(decodeList(listBytes))
}

pub fn upload(port: &mut (impl Read + Write), image: &[u8; IMAGE_SIZE]) -> Result<Status, LinkError> {
    verdict(port, Command::Upload, image)
}

pub fn run(port: &mut (impl Read + Write), imageId: u8) -> Result<Status, LinkError> {
    verdict(port, Command::Run, &[imageId])
}

/// Upload/Run: any status is an answer, but the reply must have no payload.
fn verdict(port: &mut (impl Read + Write), command: Command, request: &[u8]) -> Result<Status, LinkError> {
    let mut reply = [0u8; MAX_PAYLOAD];
    let (status, length) = exchange(port, command, request, &mut reply)?;
    if length != 0 {
        return Err(LinkError::UnexpectedReply);
    }
    Ok(status)
}

