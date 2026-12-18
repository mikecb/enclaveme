//! Splits one fuzz input into several byte strings, each behind a two-byte
//! big-endian length. What is left after the last length is the last part.

pub fn part<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    let Some((len, tail)) = rest.split_first_chunk::<2>() else {
        return std::mem::take(rest);
    };
    let len = usize::from(u16::from_be_bytes(*len)).min(tail.len());
    let (part, tail) = tail.split_at(len);
    *rest = tail;
    part
}
