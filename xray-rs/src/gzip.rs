#[cfg(all(unix, not(target_env = "msvc")))]
mod imp {
    use std::ffi::c_void;
    use std::os::raw::{c_char, c_int, c_uint, c_ulong};

    #[repr(C)]
    struct ZStream {
        next_in: *mut u8,
        avail_in: c_uint,
        total_in: c_ulong,
        next_out: *mut u8,
        avail_out: c_uint,
        total_out: c_ulong,
        msg: *mut c_char,
        state: *mut c_void,
        zalloc: Option<unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> *mut c_void>,
        zfree: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
        opaque: *mut c_void,
        data_type: c_int,
        adler: c_ulong,
        reserved: c_ulong,
    }

    impl ZStream {
        fn zeroed() -> Self {
            Self {
                next_in: std::ptr::null_mut(),
                avail_in: 0,
                total_in: 0,
                next_out: std::ptr::null_mut(),
                avail_out: 0,
                total_out: 0,
                msg: std::ptr::null_mut(),
                state: std::ptr::null_mut(),
                zalloc: None,
                zfree: None,
                opaque: std::ptr::null_mut(),
                data_type: 0,
                adler: 0,
                reserved: 0,
            }
        }
    }

    #[link(name = "z")]
    extern "C" {
        fn zlibVersion() -> *const c_char;
        fn inflateInit2_(
            strm: *mut ZStream,
            window_bits: c_int,
            version: *const c_char,
            stream_size: c_int,
        ) -> c_int;
        fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
        fn inflateEnd(strm: *mut ZStream) -> c_int;
    }

    const Z_OK: c_int = 0;
    const Z_STREAM_END: c_int = 1;
    const Z_BUF_ERROR: c_int = -5;

    pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
        gunzip_limited(data, usize::MAX)
    }

    pub fn gunzip_limited(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Err("empty gzip payload".to_string());
        }
        let mut strm = ZStream::zeroed();
        let rc = unsafe {
            inflateInit2_(
                &mut strm,
                16 + 15,
                zlibVersion(),
                std::mem::size_of::<ZStream>() as c_int,
            )
        };
        if rc != Z_OK {
            return Err(format!("failed to initialize gzip decompressor: {rc}"));
        }
        strm.next_in = data.as_ptr() as *mut u8;
        strm.avail_in = data.len() as c_uint;
        let mut out = Vec::with_capacity(data.len().saturating_mul(2).max(64));
        let mut buf = vec![0u8; 64 * 1024];
        let result = loop {
            strm.next_out = buf.as_mut_ptr();
            strm.avail_out = buf.len() as c_uint;
            let ret = unsafe { inflate(&mut strm, 0) };
            let produced = buf.len() - strm.avail_out as usize;
            if out.len().saturating_add(produced) > max_size {
                break Err("gzip output exceeds size limit".to_string());
            }
            out.extend_from_slice(&buf[..produced]);
            if ret == Z_STREAM_END {
                break Ok(());
            }
            if ret == Z_OK {
                if produced == 0 && strm.avail_in == 0 {
                    break Err("truncated gzip stream".to_string());
                }
                continue;
            }
            if ret == Z_BUF_ERROR && produced > 0 {
                continue;
            }
            let msg = if strm.msg.is_null() {
                String::new()
            } else {
                unsafe { std::ffi::CStr::from_ptr(strm.msg).to_string_lossy().to_string() }
            };
            break Err(format!(
                "gzip decompression failed with code {ret}: {msg}"
            ));
        };
        unsafe {
            inflateEnd(&mut strm);
        }
        result.map(|_| out)
    }
}

#[cfg(not(all(unix, not(target_env = "msvc"))))]
mod imp {
    pub fn gunzip(_data: &[u8]) -> Result<Vec<u8>, String> {
        Err("gzip decompression is not supported on this platform".to_string())
    }

    pub fn gunzip_limited(_data: &[u8], _max_size: usize) -> Result<Vec<u8>, String> {
        Err("gzip decompression is not supported on this platform".to_string())
    }
}

pub use imp::{gunzip, gunzip_limited};

#[cfg(test)]
mod tests {
    use super::gunzip;

    #[test]
    fn gunzip_small_and_large_streams() {
        let small = [
            31u8, 139, 8, 0, 72, 106, 52, 107, 2, 255, 203, 72, 205, 201, 201, 87, 72, 206, 207,
            45, 40, 74, 45, 46, 78, 77, 81, 72, 47, 42, 72, 6, 0, 31, 249, 186, 206, 21, 0, 0,
            0,
        ];
        assert_eq!(gunzip(&small).unwrap(), b"hello compressed grpc");

        let big = [
            31, 139, 8, 0, 241, 106, 52, 107, 2, 255, 237, 193, 49, 1, 0, 0,
            0, 194, 160, 108, 235, 95, 202, 18, 158, 64, 1, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 111, 3,
            184, 134, 197, 171, 112, 17, 1, 0,
        ];
        assert_eq!(gunzip(&big).unwrap(), vec![b'A'; 70000]);
        assert!(gunzip(&[1, 2, 3]).is_err());
    }
}
