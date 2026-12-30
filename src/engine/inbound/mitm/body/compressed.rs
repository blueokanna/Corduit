//! Decode one complete HTTP content coding. The input is the entire framed
//! representation, so a valid prefix with trailing bytes is not sufficient.
use super::{BODY_LIMIT, Error, Result};
use brotli_decompressor::{
    Allocator, BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc,
};
use flate2::{Decompress, FlushDecompress, Status};
use std::io::Read;

fn invalid() -> Error {
    Error::protocol("Invalid compressed HTTP body")
}

// Include the overflow byte in the last allocation. Asking Vec for just one
// more byte at the cap would double its capacity while checking the trailer.
fn grow(plain: &mut Vec<u8>, limit: usize) -> Result<()> {
    let next = (plain.len() * 2).max(4096);
    let size = if next >= limit { limit + 1 } else { next };
    plain
        .try_reserve_exact(size - plain.len())
        .map_err(std::io::Error::other)?;
    plain.resize(size, 0);
    Ok(())
}

pub(super) fn gzip(input: &[u8], plain: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut decoder = flate2::bufread::MultiGzDecoder::new(input);
    let mut written = 0;
    loop {
        if written == plain.len() {
            grow(plain, limit)?;
        }
        let n = decoder.read(&mut plain[written..])?;
        written += n;
        if n == 0 || written > limit {
            plain.truncate(written);
            return Ok(());
        }
    }
}

pub(super) fn deflate(input: &[u8], plain: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut decoder = Decompress::new(true);
    loop {
        let (read, written) = (decoder.total_in() as usize, decoder.total_out() as usize);
        if written == plain.len() {
            grow(plain, limit)?;
        }
        let status = decoder
            .decompress(&input[read..], &mut plain[written..], FlushDecompress::None)
            .map_err(|_| invalid())?;
        let n = decoder.total_out() as usize;
        if n > limit {
            return Ok(());
        }
        if status == Status::StreamEnd {
            if decoder.total_in() as usize != input.len() {
                return Err(invalid());
            }
            plain.truncate(n);
            return Ok(());
        }
        if n == written && decoder.total_in() as usize == read {
            return Err(invalid());
        }
    }
}

// The decoder can reserve its history window before yielding a single byte.
// Cap that allocation too, allowing space for the decoder's write-ahead slack.
#[derive(Default)]
struct History {
    oversized: bool,
}

impl Allocator<u8> for History {
    type AllocatedMemory = <StandardAlloc as Allocator<u8>>::AllocatedMemory;

    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        if len > BODY_LIMIT + 1024 {
            self.oversized = true;
            return Default::default();
        }
        StandardAlloc::default().alloc_cell(len)
    }

    fn free_cell(&mut self, cell: Self::AllocatedMemory) {
        drop(cell);
    }
}

pub(super) fn brotli(input: &[u8], plain: &mut Vec<u8>, limit: usize) -> Result<bool> {
    let mut decoder = BrotliState::new_strict(
        History::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    // With an explicit initial size the decoder grows on demand instead of
    // jumping to the advertised window for a series of small metablocks.
    decoder.set_initial_ring_buffer_size(1024);
    let (mut remaining, mut offset, mut written, mut total) = (input.len(), 0, 0, 0);
    loop {
        grow(plain, limit)?;
        let mut available = plain.len() - written;
        let status = BrotliDecompressStream(
            &mut remaining,
            &mut offset,
            input,
            &mut available,
            &mut written,
            plain,
            &mut total,
            &mut decoder,
        );
        if decoder.alloc_u8.oversized || written > limit {
            return Ok(false);
        }
        match status {
            BrotliResult::ResultSuccess if remaining == 0 => {
                plain.truncate(written);
                return Ok(true);
            }
            BrotliResult::NeedsMoreOutput if available == 0 => (),
            _ => return Err(invalid()),
        }
    }
}
