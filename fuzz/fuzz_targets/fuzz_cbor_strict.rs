#![no_main]
//! Invariants of the strict CBOR codec on arbitrary input:
//! - an accepted buffer re-encodes to exactly the same bytes;
//! - the canonical encoder's output always decodes to an equal value.
use cat_token::cbor;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = cbor::from_slice(data) {
        let encoded = cbor::to_vec(&value).expect("accepted value must encode");
        assert_eq!(encoded, data, "accepted input is not a fixed point");
        let again = cbor::from_slice(&encoded).expect("canonical output must decode");
        assert_eq!(cbor::to_vec(&again).unwrap(), encoded);
    }
    let _ = cat_token::cwt::peek_issuer(data);
});
