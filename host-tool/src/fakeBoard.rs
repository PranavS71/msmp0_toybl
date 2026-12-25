//! TEST ONLY: stands in for the board at the other end of the serial cable.
//!
//! Bytes written to it are collected into a frame; when a whole frame has
//! arrived it's handled exactly like the bootloader will: parseCommandHeader,
//! checkCrc, then the real toybl-core handleCommand on a MockFlash with the
//! TEST_ONLY keys. The reply frame is then waiting to be read.
//! No launching: a Run that would launch just records the image ID.

use std::io::{self, ErrorKind, Read, Write};
use toybl_core::commands::handleCommand;
use toybl_core::flash::MockFlash;
use toybl_core::slots::SLOTS_BASE;
use toybl_format::protocol::{
    checkCrc, encodeFrame, parseCommandHeader, Command, Status, CRC_SIZE, FRAME_HEADER_SIZE, MAX_FRAME, MAX_PAYLOAD,
};
use toybl_format::CODE_SIZE;
use toybl_verify::testSupport::{testPublicKey, TEST_MASTER_KEY};
use toybl_verify::verifyImage;

pub struct FakeBoard {
    flash: MockFlash<0x5800>,
    request: [u8; MAX_FRAME],
    requestLength: usize,
    response: [u8; MAX_FRAME],
    responseStart: usize,
    responseEnd: usize,
    /// The image ID a Run would have jumped into.
    pub launched: Option<u32>,
}

impl FakeBoard {
    pub fn new() -> Self {
        FakeBoard {
            flash: MockFlash::new(SLOTS_BASE),
            request: [0; MAX_FRAME],
            requestLength: 0,
            response: [0; MAX_FRAME],
            responseStart: 0,
            responseEnd: 0,
            launched: None,
        }
    }

    fn reply(&mut self, status: Status, payload: &[u8]) {
        self.responseEnd = encodeFrame(status as u8, payload, &mut self.response).unwrap();
        self.responseStart = 0;
        self.requestLength = 0;
    }

    /// Called after every received byte: act once a whole frame is in.
    fn onByte(&mut self) {
        if self.requestLength < FRAME_HEADER_SIZE {
            return;
        }
        let header: [u8; FRAME_HEADER_SIZE] = self.request[..FRAME_HEADER_SIZE].try_into().unwrap();
        let (command, length) = match parseCommandHeader(&header) {
            Ok(parsed) => parsed,
            Err(error) => return self.reply(error.into(), &[]),
        };
        if self.requestLength < FRAME_HEADER_SIZE + length + CRC_SIZE {
            return;
        }
        let payloadEnd = FRAME_HEADER_SIZE + length;
        let crc: [u8; CRC_SIZE] = self.request[payloadEnd..payloadEnd + CRC_SIZE].try_into().unwrap();
        let payload = self.request;
        if let Err(error) = checkCrc(&header, &payload[FRAME_HEADER_SIZE..payloadEnd], &crc) {
            return self.reply(error.into(), &[]);
        }

        let mut replyPayload = [0u8; MAX_PAYLOAD];
        let result = handleCommand(
            &mut self.flash,
            command,
            &payload[FRAME_HEADER_SIZE..payloadEnd],
            &mut replyPayload,
            |image, minVersion| {
                let mut decrypted = [0u8; CODE_SIZE];
                verifyImage(image, &testPublicKey(), &TEST_MASTER_KEY, minVersion, &mut decrypted)
            },
        );
        if command == Command::Run {
            self.launched = result.launch.map(|target| target.imageId);
        }
        self.reply(result.status, &replyPayload[..result.length]);
    }
}

impl Write for FakeBoard {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        for &byte in data {
            if self.requestLength == MAX_FRAME {
                self.requestLength = 0; // can't happen: the header check stops it
            }
            self.request[self.requestLength] = byte;
            self.requestLength += 1;
            self.onByte();
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for FakeBoard {
    /// Nothing to read behaves like a serial port timing out.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.responseStart == self.responseEnd {
            return Err(io::Error::new(ErrorKind::TimedOut, "fake board: nothing to read"));
        }
        let n = buf.len().min(self.responseEnd - self.responseStart);
        buf[..n].copy_from_slice(&self.response[self.responseStart..self.responseStart + n]);
        self.responseStart += n;
        Ok(n)
    }
}

/// A board that's unplugged: swallows everything, never answers.
pub struct SilentBoard;

impl Write for SilentBoard {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for SilentBoard {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::TimedOut, "silent board"))
    }
}
