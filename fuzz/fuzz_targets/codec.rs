//! The message, extension and DER decoders. Byte 0 selects the decoder, see
//! `qumtls::fuzzing::decode`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| qumtls::fuzzing::decode(input));
