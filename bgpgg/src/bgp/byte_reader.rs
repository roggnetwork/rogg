// Copyright 2026 rogg Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounds-checked reads for wire parsing. Integers are big-endian (network
//! byte order). `ByteReader` walks variable-length data and fails with
//! `Truncated`. `exact` reads a field that is one fixed-size value and fails
//! with `WrongLength`. Nothing panics. Callers map the errors to the BGP error
//! for the field.

/// Not enough bytes left for a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated {
    pub wanted: usize,
    pub left: usize,
}

/// A fixed-size field has the wrong length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongLength {
    pub wanted: usize,
    pub got: usize,
}

/// The whole slice as exactly N bytes. Build the value with std, e.g.
/// `u32::from_be_bytes` or `Ipv4Addr::from`.
pub fn exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], WrongLength> {
    <[u8; N]>::try_from(bytes).map_err(|_| WrongLength {
        wanted: N,
        got: bytes.len(),
    })
}

/// A cursor over a byte slice. Each read consumes from the front: the
/// slice shrinks, so there is no separate offset. A failed read consumes
/// nothing.
#[derive(Debug, Clone)]
pub struct ByteReader<'a> {
    /// Bytes not read yet.
    buf: &'a [u8],
}

impl<'a> ByteReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        ByteReader { buf }
    }

    /// Number of bytes not read yet.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True when every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The bytes not read yet, without consuming them.
    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    /// Consume the next `n` bytes and return them.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Truncated> {
        let Some((head, tail)) = self.buf.split_at_checked(n) else {
            return Err(Truncated {
                wanted: n,
                left: self.buf.len(),
            });
        };
        self.buf = tail;
        Ok(head)
    }

    /// Consume the next `n` bytes as a sub-reader, e.g. a length-prefixed
    /// field. Reads on the sub-reader can't go past the field.
    pub fn take(&mut self, n: usize) -> Result<ByteReader<'a>, Truncated> {
        self.bytes(n).map(ByteReader::new)
    }

    /// Consume the next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Truncated> {
        let Some((head, tail)) = self.buf.split_first_chunk::<N>() else {
            return Err(Truncated {
                wanted: N,
                left: self.buf.len(),
            });
        };
        self.buf = tail;
        Ok(*head)
    }

    /// Consume one byte.
    pub fn u8(&mut self) -> Result<u8, Truncated> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// Consume a big-endian u16 (2 bytes).
    pub fn u16(&mut self) -> Result<u16, Truncated> {
        self.array::<2>().map(u16::from_be_bytes)
    }

    /// Consume a big-endian u32 (4 bytes).
    pub fn u32(&mut self) -> Result<u32, Truncated> {
        self.array::<4>().map(u32::from_be_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reader() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let mut reader = ByteReader::new(&data);
        assert_eq!(reader.u8(), Ok(0x01));
        assert_eq!(reader.u16(), Ok(0x0203));
        assert_eq!(reader.len(), 4);
        assert_eq!(reader.rest(), &[0x04, 0x05, 0x06, 0x07]);
        assert_eq!(reader.u32(), Ok(0x04050607));
        assert!(reader.is_empty());
        assert_eq!(reader.u8(), Err(Truncated { wanted: 1, left: 0 }));
    }

    #[test]
    fn test_reader_truncated() {
        let data = [0x01, 0x02, 0x03];
        type Read = fn(&mut ByteReader) -> Result<(), Truncated>;
        let cases: Vec<(&str, Read, usize)> = vec![
            ("u32", |r| r.u32().map(|_| ()), 4),
            ("array", |r| r.array::<16>().map(|_| ()), 16),
            ("bytes", |r| r.bytes(5).map(|_| ()), 5),
            ("take", |r| r.take(4).map(|_| ()), 4),
        ];
        for (name, read, wanted) in cases {
            let mut reader = ByteReader::new(&data);
            assert_eq!(
                read(&mut reader),
                Err(Truncated { wanted, left: 3 }),
                "{name}"
            );
            // A failed read consumes nothing
            assert_eq!(reader.len(), 3, "{name}");
        }
    }

    #[test]
    fn test_exact() {
        type Exact = Result<[u8; 2], WrongLength>;
        let cases: Vec<(&[u8], Exact)> = vec![
            (&[0x01, 0x02], Ok([0x01, 0x02])),
            (&[0x01], Err(WrongLength { wanted: 2, got: 1 })),
            (&[0x01, 0x02, 0x03], Err(WrongLength { wanted: 2, got: 3 })),
            (&[], Err(WrongLength { wanted: 2, got: 0 })),
        ];
        for (bytes, expected) in cases {
            assert_eq!(exact::<2>(bytes), expected, "{bytes:?}");
        }
    }

    #[test]
    fn test_reader_take() {
        let data = [0x00, 0x02, 0xaa, 0xbb, 0xcc];
        let mut reader = ByteReader::new(&data);
        let len = reader.u16().unwrap() as usize;
        let mut field = reader.take(len).unwrap();
        assert_eq!(field.u16(), Ok(0xaabb));
        assert_eq!(field.u8(), Err(Truncated { wanted: 1, left: 0 }));
        assert_eq!(reader.rest(), &[0xcc]);
    }
}
