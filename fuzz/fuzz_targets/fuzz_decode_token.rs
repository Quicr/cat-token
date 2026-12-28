#![no_main]
use cat_token::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A fixed key keeps the input → outcome mapping deterministic. Both
    // decoder paths run: direct algorithm, and resolver (which peeks `iss`
    // from the unverified payload before signature verification).
    let alg = HmacSha256Algorithm::new(&[7u8; 32]);
    let _ = Decoder::with_algorithm(&alg)
        .limits(CwtLimits::default())
        .decode(data);
    let resolver = SingleKeyResolver::new(HmacSha256Algorithm::new(&[7u8; 32]), "issuer");
    let _ = Decoder::with_resolver(&resolver).decode(data);
});
