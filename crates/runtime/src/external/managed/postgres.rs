use super::*;
use futures_util::TryStreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_postgres::{
    NoTls,
    config::SslMode,
    types::{FromSql, ToSql, Type},
};
use wit::Scalar;

pub(super) struct Connection {
    client: tokio_postgres::Client,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(super) async fn request_tls(s: &mut TcpStream) -> Result<(), Code> {
    s.write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
        .await
        .map_err(|_| Code::Unavailable)?;
    if s.read_u8().await.map_err(|_| Code::Unavailable)? != b'S' {
        return Err(Code::Denied);
    }
    Ok(())
}
pub(super) async fn connect(
    stream: Wire,
    user: &str,
    db: &str,
    secret: &str,
) -> Result<Connection, Code> {
    // TLS, when configured, is already established against the pinned hostname.
    let (client,conn)=tokio_postgres::Config::new().user(user).password(secret).dbname(db)
        .options("-c statement_timeout=300 -c lock_timeout=100 -c idle_in_transaction_session_timeout=500")
        .ssl_mode(SslMode::Disable).connect_raw(stream,NoTls).await.map_err(|_|Code::Unavailable)?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(Connection { client, task })
}

pub(super) fn bounded(v: &Scalar) -> bool {
    match v {
        Scalar::Text(s) => s.len() <= 1024,
        Scalar::Binary(b) => b.len() <= 4096,
        Scalar::DecimalText(_) => false,
        _ => true,
    }
}

type Parameter = Box<dyn ToSql + Sync + Send>;
fn parameter(v: Scalar, t: &Type) -> Result<Parameter, Code> {
    let invalid = |_| Code::InvalidArgument;
    Ok(match (v, t) {
        (Scalar::Integer(i), &Type::INT4) => Box::new(i32::try_from(i).map_err(invalid)?),
        (Scalar::Integer(i), &Type::INT8) => Box::new(i),
        (Scalar::Boolean(b), &Type::BOOL) => Box::new(b),
        (Scalar::Text(s), &Type::TEXT | &Type::VARCHAR) => Box::new(s),
        (Scalar::Binary(b), &Type::BYTEA) => Box::new(b),
        (Scalar::NullValue, &Type::TEXT | &Type::VARCHAR) => Box::new(None::<String>),
        (Scalar::NullValue, &Type::INT8) => Box::new(None::<i64>),
        (Scalar::NullValue, &Type::INT4) => Box::new(None::<i32>),
        (Scalar::NullValue, &Type::BOOL) => Box::new(None::<bool>),
        (Scalar::NullValue, &Type::BYTEA) => Box::new(None::<Vec<u8>>),
        _ => return Err(Code::InvalidArgument),
    })
}

// Decode finite NUMERIC in PostgreSQL's base-10000 binary representation.
// Preserve display scale, including trailing zeroes, and bound expansion.
struct Decimal(String);
impl<'a> FromSql<'a> for Decimal {
    fn accepts(ty: &Type) -> bool {
        ty == &Type::NUMERIC
    }
    fn from_sql(_: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if raw.len() < 8 || raw.len() > 520 {
            return Err("numeric size".into());
        }
        let word = |i| u16::from_be_bytes([raw[i], raw[i + 1]]);
        let n = word(0) as usize;
        let weight = word(2) as i16 as i32;
        let scale = word(6) as usize;
        if raw.len() != 8 + n * 2
            || weight.abs() > 255
            || scale > 1024
            || !matches!(word(4), 0 | 0x4000)
        {
            return Err("numeric format".into());
        }
        let digit = |place: i32| {
            let i = weight - place;
            if (0..n as i32).contains(&i) {
                word(8 + i as usize * 2)
            } else {
                0
            }
        };
        if (0..n).any(|i| word(8 + 2 * i) > 9999) {
            return Err("numeric digit".into());
        }
        let mut s = if word(4) == 0x4000 {
            "-".to_owned()
        } else {
            String::new()
        };
        s.push_str(&digit(weight.max(0)).to_string());
        for i in (0..weight).rev() {
            s.push_str(&format!("{:04}", digit(i)));
        }
        if scale > 0 {
            s.push('.');
            let size = s.len() + scale;
            for i in 1..=scale.div_ceil(4) {
                s.push_str(&format!("{:04}", digit(-(i as i32))));
            }
            s.truncate(size);
        }
        Ok(Self(s))
    }
}

fn value(row: &tokio_postgres::Row, i: usize, ty: &Type) -> Result<Scalar, Code> {
    macro_rules! read {
        ($t:ty,$f:expr) => {
            row.try_get::<_, Option<$t>>(i)
                .map_err(|_| Code::Protocol)?
                .map($f)
                .unwrap_or(Scalar::NullValue)
        };
    }
    Ok(match *ty {
        Type::TEXT | Type::VARCHAR => read!(String, Scalar::Text),
        Type::BYTEA => read!(Vec<u8>, Scalar::Binary),
        Type::INT4 => read!(i32, |i| Scalar::Integer(i64::from(i))),
        Type::INT8 => read!(i64, Scalar::Integer),
        Type::BOOL => read!(bool, Scalar::Boolean),
        Type::NUMERIC => read!(Decimal, |v| Scalar::DecimalText(v.0)),
        _ => return Err(Code::Unsupported),
    })
}

impl Connection {
    pub(super) fn closed(&self) -> bool {
        self.client.is_closed()
    }
    pub(super) async fn query(
        &self,
        scope: &Scope,
        config: &ksip_config::external::Statement,
        params: Vec<Scalar>,
    ) -> Result<Outcome, Code> {
        let statement = self
            .client
            .prepare(&config.sql)
            .await
            .map_err(|_| Code::Protocol)?;
        if statement.params().len() != params.len() || statement.columns().len() > 16 {
            return Err(Code::InvalidArgument);
        }
        let bound = params
            .into_iter()
            .zip(statement.params())
            .map(|(v, t)| parameter(v, t))
            .collect::<Result<Vec<_>, _>>()?;
        let args: Vec<&(dyn ToSql + Sync)> = bound.iter().map(|v| &**v as _).collect();
        if !scope.live() {
            return Err(Code::Canceled);
        }
        if config.write {
            if !statement.columns().is_empty() {
                return Err(Code::Denied);
            }
            return self
                .client
                .execute(&statement, &args)
                .await
                .map(Outcome::Count)
                .map_err(|_| Code::Protocol);
        }
        let columns = statement
            .columns()
            .iter()
            .map(|c| c.name().to_owned())
            .collect();
        let stream = self
            .client
            .query_raw(&statement, args)
            .await
            .map_err(|_| Code::Protocol)?;
        tokio::pin!(stream);
        let mut rows = Vec::new();
        while let Some(row) = stream.try_next().await.map_err(|_| Code::Protocol)? {
            if rows.len() >= 32 {
                return Err(Code::ResponseTooLarge);
            }
            let mut cells = Vec::new();
            for (i, col) in statement.columns().iter().enumerate() {
                let scalar = value(&row, i, col.type_())?;
                let size = match &scalar {
                    Scalar::Text(t) | Scalar::DecimalText(t) => t.len(),
                    Scalar::Binary(b) => b.len(),
                    _ => 8,
                };
                if size > 4096 || !scope.spend(size) {
                    return Err(Code::ResponseTooLarge);
                }
                cells.push(scalar);
            }
            rows.push(cells);
        }
        Ok(Outcome::Rows(wit::ResultSet { columns, rows }))
    }
}
