#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use lwallet_bitcoin::{ScriptPolicy, analyze_psbt};
use lwallet_core::Network;

fuzz_target!(|data: &[u8]| {
    let policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
    let _result = analyze_psbt::<32>(data, &policy);
});
