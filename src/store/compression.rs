use std::io::{self, Write};

use lz4_flex::frame::FrameEncoder;
use zstd::stream::write::Encoder as ZstdEncoder;

use super::FinishableWrite;
use crate::config::CompressionAlgo;

enum CompressedInner<W: Write> {
    None(W),
    Lz4(FrameEncoder<W>),
    Zstd(ZstdEncoder<'static, W>),
    Finished,
}

pub struct CompressedWriter<W: Write> {
    inner: CompressedInner<W>,
}

impl<W: Write> CompressedWriter<W> {
    pub fn new(inner: W, algo: CompressionAlgo) -> io::Result<Self> {
        let inner = match algo {
            CompressionAlgo::None => CompressedInner::None(inner),
            CompressionAlgo::Lz4 => CompressedInner::Lz4(FrameEncoder::new(inner)),
            CompressionAlgo::Zstd => CompressedInner::Zstd(ZstdEncoder::new(inner, 3)?),
        };
        Ok(Self { inner })
    }

    pub fn finish(&mut self) -> io::Result<()> {
        let inner = std::mem::replace(&mut self.inner, CompressedInner::Finished);
        match inner {
            CompressedInner::None(mut w) => w.flush(),
            CompressedInner::Lz4(enc) => {
                let mut w = enc.finish()?;
                w.flush()
            }
            CompressedInner::Zstd(enc) => {
                let mut w = enc.finish()?;
                w.flush()
            }
            CompressedInner::Finished => Ok(()),
        }
    }
}

impl<W: Write> Write for CompressedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            CompressedInner::None(w) => w.write(buf),
            CompressedInner::Lz4(enc) => enc.write(buf),
            CompressedInner::Zstd(enc) => enc.write(buf),
            CompressedInner::Finished => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "writer already finished",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            CompressedInner::None(w) => w.flush(),
            CompressedInner::Lz4(enc) => enc.flush(),
            CompressedInner::Zstd(enc) => enc.flush(),
            CompressedInner::Finished => Ok(()),
        }
    }
}

impl<W: Write + Send> FinishableWrite for CompressedWriter<W> {
    fn finish(&mut self) -> io::Result<()> {
        CompressedWriter::finish(self)
    }
}
