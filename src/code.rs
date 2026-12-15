// SPDX-License-Identifier: GPL-3.0-or-later
//! Confirmation codes for the steps that cannot be undone.
//!
//! Uninstalling VeilVoice IPS, pausing it, or removing a program it found in
//! startup asks the person to type back a code of 14 to 20 letters and digits.
//! The point is not secrecy, since the code is shown on the screen. The point
//! is that a script driving the window or the terminal cannot know it in
//! advance, and a person cannot agree to it by reflex.
//!
//! Every character comes from the operating system's random source through
//! rejection sampling, so each of the 62 characters is exactly as likely as any
//! other.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::Error;

/// The characters a code is made of: letters of both cases and digits.
const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The shortest code.
pub const SHORTEST: usize = 14;
/// The longest code.
pub const LONGEST: usize = 20;

/// One random byte.
fn byte() -> Result<u8, Error> {
    let mut b = [0u8; 1];
    getrandom::getrandom(&mut b).map_err(|_| Error::Random)?;
    Ok(b[0])
}

/// A uniformly random number below `n`, for `n` of at most 256.
fn below(n: u16) -> Result<u8, Error> {
    // The largest multiple of `n` that fits in a byte. Anything at or above it
    // is thrown away, because keeping it would make the low values likelier.
    let limit = 256 - (256 % n);
    loop {
        let b = u16::from(byte()?);
        if b < limit {
            return Ok((b % n) as u8);
        }
    }
}

/// A new confirmation code, between [`SHORTEST`] and [`LONGEST`] long.
pub fn generate() -> Result<String, Error> {
    let spread = (LONGEST - SHORTEST + 1) as u16;
    let len = SHORTEST + usize::from(below(spread)?);
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        out.push(char::from(ALPHABET[usize::from(below(62)?)]));
    }
    Ok(out)
}

/// Whether `typed` is `code`, with spaces either side ignored. Two of the
/// same length are compared without stopping at the first difference; a
/// different length is refused at once, which gives nothing away because the
/// code's length is shown on screen with it.
pub fn matches(code: &str, typed: &str) -> bool {
    let (a, b) = (code.as_bytes(), typed.trim().as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_the_right_length_and_alphabet() {
        for _ in 0..200 {
            let code = generate().unwrap();
            assert!((SHORTEST..=LONGEST).contains(&code.len()));
            assert!(code.bytes().all(|b| ALPHABET.contains(&b)));
        }
    }

    #[test]
    fn two_codes_differ() {
        assert_ne!(generate().unwrap(), generate().unwrap());
    }

    #[test]
    fn only_the_exact_code_matches() {
        assert!(matches("Ab3dEf7hIj9kLm", " Ab3dEf7hIj9kLm\n"));
        assert!(!matches("Ab3dEf7hIj9kLm", "ab3dEf7hIj9kLm"));
        assert!(!matches("Ab3dEf7hIj9kLm", "Ab3dEf7hIj9kL"));
    }

    /// Rejection sampling keeps every value equally likely.
    #[test]
    fn below_never_reaches_its_bound() {
        for _ in 0..1000 {
            assert!(below(62).unwrap() < 62);
            assert!(below(7).unwrap() < 7);
        }
    }
}
