#![no_main]

use libbz2_rs_sys::{bz_stream, BZ2_bzDecompress, BZ2_bzDecompressEnd, BZ2_bzDecompressInit};
use libbz2_rs_sys::{BZ_DATA_ERROR, BZ_DATA_ERROR_MAGIC, BZ_OK, BZ_STREAM_END};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|fuzz_data: &[u8]| {
    let small = fuzz_data
        .get(fuzz_data.len() / 2)
        .is_some_and(|v| v % 2 == 0);

    let mut stream: bz_stream = bz_stream::zeroed();
    let ret = unsafe { BZ2_bzDecompressInit(&mut stream, 0, small as _) };
    assert_eq!(ret, BZ_OK);

    let mut output = vec![0u8; fuzz_data.len().max(1) + (1 << 20)];

    stream.next_in = fuzz_data.as_ptr() as *mut core::ffi::c_char;
    stream.avail_in = fuzz_data.len() as _;
    stream.next_out = output.as_mut_ptr().cast::<core::ffi::c_char>();
    stream.avail_out = output.len() as _;

    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 64 {
            break;
        }
        match unsafe { BZ2_bzDecompress(&mut stream) } {
            BZ_STREAM_END => break,
            BZ_OK => {
                // Output filled: hand back a fresh buffer and keep going on the
                // same stream (a legal re-entry, allowed after BZ_OK).
                stream.next_out = output.as_mut_ptr().cast::<core::ffi::c_char>();
                stream.avail_out = output.len() as _;
                if stream.avail_in == 0 {
                    break;
                }
            }
            BZ_DATA_ERROR | BZ_DATA_ERROR_MAGIC => {
                // Out-of-contract re-entry: a streaming caller
                // pulls one more event after the error, so the decoder
                // is invoked again on the already-failed stream. This
                // is where the save-area panics fire.
                stream.next_out = output.as_mut_ptr().cast::<core::ffi::c_char>();
                stream.avail_out = output.len() as _;
                let _ = unsafe { BZ2_bzDecompress(&mut stream) };
                break;
            }
            _ => break,
        }
    }

    let total = (u64::from(stream.total_out_hi32) << 32) | u64::from(stream.total_out_lo32);
    let n = usize::try_from(total).unwrap_or(0).min(output.len());
    std::hint::black_box(&output[..n]);

    unsafe {
        BZ2_bzDecompressEnd(&mut stream);
    }
});
