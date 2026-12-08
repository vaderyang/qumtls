use std::io::{self, Read, Write};

use crate::conn::ConnIo;

/// A borrowed TLS connection and socket, in the shape of rustls's `Stream`.
pub struct Stream<'a, C, T> {
    pub conn: &'a mut C,
    pub sock: &'a mut T,
}

impl<'a, C, T> Stream<'a, C, T> {
    pub fn new(conn: &'a mut C, sock: &'a mut T) -> Self {
        Self { conn, sock }
    }
}

/// An owned TLS connection and socket, in the shape of rustls's `StreamOwned`.
pub struct StreamOwned<C, T> {
    pub conn: C,
    pub sock: T,
}

impl<C, T> StreamOwned<C, T> {
    pub fn new(conn: C, sock: T) -> Self {
        Self { conn, sock }
    }

    pub fn get_ref(&self) -> (&C, &T) {
        (&self.conn, &self.sock)
    }

    pub fn get_mut(&mut self) -> (&mut C, &mut T) {
        (&mut self.conn, &mut self.sock)
    }
}

fn drive_read<C: ConnIo, T: Read + Write>(
    conn: &mut C,
    sock: &mut T,
    buf: &mut [u8],
) -> io::Result<usize> {
    if buf.is_empty() || conn.plaintext_len() > 0 {
        return conn.read_plaintext(buf);
    }
    conn.complete_prior_io(sock)?;
    while conn.wants_read() {
        if conn.complete_io(sock)? == (0, 0) {
            break;
        }
    }
    conn.read_plaintext(buf)
}

fn drive_write<C: ConnIo, T: Read + Write>(
    conn: &mut C,
    sock: &mut T,
    buf: &[u8],
) -> io::Result<usize> {
    conn.complete_prior_io(sock)?;
    let n = conn.write_plaintext(buf)?;
    if n > 0 {
        // The accepted count controls which bytes the caller can safely retry.
        let _ = conn.complete_io(sock);
    }
    Ok(n)
}

impl<C: ConnIo, T: Read + Write> Read for Stream<'_, C, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        drive_read(self.conn, self.sock, buf)
    }
}

impl<C: ConnIo, T: Read + Write> Write for Stream<'_, C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        drive_write(self.conn, self.sock, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.complete_prior_io(self.sock)?;
        self.sock.flush()
    }
}

impl<C: ConnIo, T: Read + Write> Read for StreamOwned<C, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        drive_read(&mut self.conn, &mut self.sock, buf)
    }
}

impl<C: ConnIo, T: Read + Write> Write for StreamOwned<C, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        drive_write(&mut self.conn, &mut self.sock, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.complete_prior_io(&mut self.sock)?;
        self.sock.flush()
    }
}
