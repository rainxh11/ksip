//! Single-command RESP2 client. No pipelining, scripting or redirection.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

pub(super) fn key(k: &str) -> bool {
    (1..=64).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
pub(super) fn allowed(grants: &[String], op: &Operation) -> bool {
    let (name, k) = match op {
        Operation::Get(k) => ("get", k),
        Operation::Delete(k) => ("delete", k),
        Operation::Increment(k) => ("increment", k),
        Operation::Set(e) if e.value.len() <= 4096 && (1..=86_400_000).contains(&e.ttl_ms) => {
            ("set", &e.key)
        }
        _ => return false,
    };
    key(k) && grants.iter().any(|g| g == name)
}
pub(super) struct Connection(BufReader<Wire>);
pub(super) async fn connect(wire: Wire, user: &str, password: &str) -> Result<Connection, Code> {
    let mut conn = Connection(BufReader::new(wire));
    if conn
        .command(&[b"AUTH", user.as_bytes(), password.as_bytes()])
        .await?
        != "+OK"
    {
        return Err(Code::Denied);
    }
    Ok(conn)
}
impl Connection {
    async fn command(&mut self, args: &[&[u8]]) -> Result<String, Code> {
        let mut bytes = Zeroizing::new(format!("*{}\r\n", args.len()).into_bytes());
        for arg in args {
            bytes.extend(format!("${}\r\n", arg.len()).as_bytes());
            bytes.extend_from_slice(arg);
            bytes.extend(b"\r\n");
        }
        self.0
            .get_mut()
            .write_all(&bytes)
            .await
            .map_err(|_| Code::Unavailable)?;
        let mut header = Vec::new();
        while header.len() < 64 {
            let b = self.0.read_u8().await.map_err(|_| Code::Unavailable)?;
            header.push(b);
            if header.ends_with(b"\r\n") {
                header.truncate(header.len() - 2);
                if header.starts_with(b"-") {
                    return Err(Code::Protocol);
                }
                return String::from_utf8(header).map_err(|_| Code::Protocol);
            }
        }
        Err(Code::Protocol)
    }
    pub(super) async fn run(
        &mut self,
        scope: &Scope,
        prefix: &str,
        op: Operation,
    ) -> Result<Outcome, Code> {
        let name = |key: &str| format!("{prefix}{key}").into_bytes();
        match op {
            Operation::Get(k) => {
                let reply = self.command(&[b"GET", &name(&k)]).await?;
                if reply == "$-1" {
                    return Ok(Outcome::Value(None));
                }
                let len = reply
                    .strip_prefix('$')
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or(Code::Protocol)?;
                if len > 4096 || !scope.spend(len) {
                    return Err(Code::ResponseTooLarge);
                }
                let mut data = vec![0; len + 2];
                self.0
                    .read_exact(&mut data)
                    .await
                    .map_err(|_| Code::Unavailable)?;
                if !data.ends_with(b"\r\n") {
                    return Err(Code::Protocol);
                }
                data.truncate(len);
                Ok(Outcome::Value(Some(data)))
            }
            Operation::Set(e) => {
                if self
                    .command(&[
                        b"SET",
                        &name(&e.key),
                        &e.value,
                        b"PX",
                        e.ttl_ms.to_string().as_bytes(),
                    ])
                    .await?
                    != "+OK"
                {
                    return Err(Code::Protocol);
                }
                Ok(Outcome::Stored)
            }
            Operation::Increment(k) => self
                .command(&[b"INCR", &name(&k)])
                .await?
                .strip_prefix(':')
                .and_then(|s| s.parse().ok())
                .map(Outcome::Counter)
                .ok_or(Code::Protocol),
            Operation::Delete(k) => match self.command(&[b"DEL", &name(&k)]).await?.as_str() {
                ":0" => Ok(Outcome::Count(0)),
                ":1" => Ok(Outcome::Count(1)),
                _ => Err(Code::Protocol),
            },
            _ => Err(Code::Denied),
        }
    }
}
