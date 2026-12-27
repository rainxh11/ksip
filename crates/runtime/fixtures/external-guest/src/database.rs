//! Real wire interoperability probe. Only this component receives guest credentials.
use bytes::BytesMut;
use postgres_protocol::{
    IsNull,
    authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256},
    message::frontend as pg,
};
use wasip2::io::streams::{InputStream, OutputStream};

// getrandom's custom backend ABI for wasm32-unknown-unknown. The dependency
// supplies a valid writable region. Copy into it only after checking length.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    let bytes = wasip2::random::random::get_random_bytes(len as u64);
    assert_eq!(bytes.len(), len);
    // SAFETY: the freshly allocated WASI result cannot alias getrandom's buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, len);
    }
    Ok(())
}
fn credential(name: &str) -> String {
    let vars = wasip2::cli::environment::get_environment();
    assert_eq!(vars.len(), 2);
    vars.into_iter().find(|(k, _)| k == name).unwrap().1
}

fn read(i: &InputStream, n: usize) -> Vec<u8> {
    assert!(n <= 8192);
    let mut bytes = vec![];
    while bytes.len() < n {
        bytes.extend(i.blocking_read((n - bytes.len()) as u64).unwrap());
    }
    bytes
}
pub fn redis(i: &InputStream, o: &OutputStream) {
    let request = format!(
        "AUTH ksip_guest {}\r\nSET ksip:direct value PX 30000\r\nGET ksip:direct\r\nGET forbidden\r\n",
        credential("CACHE_PASSWORD")
    );
    o.blocking_write_and_flush(request.as_bytes()).unwrap();
    let expected = b"+OK\r\n+OK\r\n$5\r\nvalue\r\n-NOPERM";
    assert!(read(i, expected.len()) == expected);
}
fn message(i: &InputStream) -> (u8, Vec<u8>) {
    let header = read(i, 5);
    let len = u32::from_be_bytes(header[1..].try_into().unwrap());
    assert!((4..=8196).contains(&len));
    (header[0], read(i, len as usize - 4))
}

pub fn postgres(i: &InputStream, o: &OutputStream) {
    let mut buf = BytesMut::new();
    let send = |buf: &mut BytesMut| {
        o.blocking_write_and_flush(buf).unwrap();
        buf.clear();
    };
    pg::startup_message([("user", "ksip_guest"), ("database", "ksip_lab")], &mut buf).unwrap();
    send(&mut buf);
    let mut scram = ScramSha256::new(
        credential("DB_PASSWORD").as_bytes(),
        ChannelBinding::unsupported(),
    );
    let mut verified = false;
    loop {
        let (kind, data) = message(i);
        match kind {
            b'R' => match u32::from_be_bytes(data[..4].try_into().unwrap()) {
                10 => {
                    pg::sasl_initial_response(SCRAM_SHA_256, scram.message(), &mut buf).unwrap();
                    send(&mut buf);
                }
                11 => {
                    scram.update(&data[4..]).unwrap();
                    pg::sasl_response(scram.message(), &mut buf).unwrap();
                    send(&mut buf);
                }
                12 => {
                    scram.finish(&data[4..]).unwrap();
                    verified = true;
                }
                0 => assert!(verified),
                _ => panic!(),
            },
            b'Z' => break,
            b'S' | b'K' | b'N' => (),
            _ => panic!(),
        }
    }
    assert!(verified);
    pg::parse("", "SELECT $1::int4 + 1", [23], &mut buf).unwrap();
    assert!(
        pg::bind(
            "",
            "",
            [1],
            [41i32],
            |value, out| {
                out.extend_from_slice(&value.to_be_bytes());
                Ok(IsNull::No)
            },
            [1],
            &mut buf
        )
        .is_ok()
    );
    pg::execute("", 1, &mut buf).unwrap();
    pg::sync(&mut buf);
    send(&mut buf);
    assert_eq!(message(i).0, b'1');
    assert_eq!(message(i).0, b'2');
    let (kind, data) = message(i);
    assert_eq!(kind, b'D');
    assert_eq!(data, [0, 1, 0, 0, 0, 4, 0, 0, 0, 42]);
    pg::terminate(&mut buf);
    send(&mut buf);
}
