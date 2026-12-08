use crate::codec::Rd;
use crate::error::{Error, Result};

pub(crate) fn take<'a>(rd: &mut Rd<'a>, tag: u8) -> Result<&'a [u8]> {
    if rd.u8()? != tag {
        return Err(Error::Decode("unexpected DER tag"));
    }
    let first = rd.u8()?;
    let len = if first < 128 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > size_of::<usize>() {
            return Err(Error::Decode("invalid DER length"));
        }
        let bytes = rd.take(count)?;
        if bytes[0] == 0 || (count == 1 && bytes[0] < 128) {
            return Err(Error::Decode("non-minimal DER length"));
        }
        bytes
            .iter()
            .fold(0, |len, byte| (len << 8) | usize::from(*byte))
    };
    rd.take(len)
}

pub(crate) fn sequence(data: &[u8]) -> Result<Rd<'_>> {
    let mut rd = Rd::new(data);
    let contents = take(&mut rd, 0x30)?;
    if !rd.is_empty() {
        return Err(Error::Decode("trailing DER data"));
    }
    Ok(Rd::new(contents))
}
