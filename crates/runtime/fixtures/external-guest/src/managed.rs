wit_bindgen::generate!({path:"../../../../wit/services",world:"client"});
use ksip::services::managed::*;

fn invoke(service: &str, op: Operation) -> Result<Outcome, ErrorCode> {
    match call(service, &op) {
        Ok(success) => {
            assert_eq!(success.operation_id.len(), 32);
            Ok(success.data)
        }
        Err(failure) => {
            assert_eq!(failure.operation_id.len(), 32);
            Err(failure.code)
        }
    }
}
fn http(path: &str) -> Result<Outcome, ErrorCode> {
    invoke(
        "billing",
        Operation::Http(HttpRequest {
            path: path.into(),
            body: None,
            idempotency_key: None,
        }),
    )
}
fn query(name: &str, value: Option<&str>) -> Result<Outcome, ErrorCode> {
    invoke(
        "customers",
        Operation::Query(Statement {
            name: name.into(),
            parameters: value.into_iter().map(|s| Scalar::Text(s.into())).collect(),
        }),
    )
}
pub(super) fn check(user: &str) -> bool {
    match user {
        "103" => {
            assert!(
                matches!(http("/authenticated"),Ok(Outcome::Response(r)) if r.status==200 && r.body==b"allow")
            );
            assert!(
                matches!(invoke("cache",Operation::Increment("managed".into())),Ok(Outcome::Counter(n)) if n>0)
            );
            let Ok(Outcome::Rows(r)) = query("find", Some("alice")) else {
                return false;
            };
            r.rows.len() == 1
                && matches!(r.rows[0].as_slice(),[Scalar::Integer(1),Scalar::Text(group),Scalar::DecimalText(amount),Scalar::NullValue] if group=="primary" && amount=="100.00")
        }
        "105" => {
            matches!(http("/allow"),Ok(Outcome::Response(r)) if r.status==200 && r.body==b"allow")
        }
        "130" => {
            assert!(matches!(
                invoke(
                    "cache",
                    Operation::Set(Entry {
                        key: "data".into(),
                        value: vec![0, 255],
                        ttl_ms: 10000
                    })
                ),
                Ok(Outcome::Stored)
            ));
            assert!(
                matches!(invoke("cache",Operation::Get("data".into())),Ok(Outcome::Value(Some(value))) if value==[0,255])
            );
            assert!(matches!(
                invoke("cache", Operation::Delete("data".into())),
                Ok(Outcome::Count(1))
            ));
            matches!(
                invoke("cache", Operation::Get("data".into())),
                Ok(Outcome::Value(None))
            )
        }
        "131" => {
            matches!(
                invoke("cache", Operation::Get("forbidden:key".into())),
                Err(ErrorCode::Denied)
            ) && matches!(
                invoke("other", Operation::Increment("data".into())),
                Err(ErrorCode::Denied)
            ) && matches!(query("missing", None), Err(ErrorCode::Denied))
                && matches!(http("/admin"), Err(ErrorCode::Denied))
        }
        "132" => {
            matches!(query("find",Some("alice' OR 'a'='a")),Ok(Outcome::Rows(r)) if r.rows.is_empty())
        }
        "133" => {
            assert!(matches!(
                invoke(
                    "customers",
                    Operation::Execute(Statement {
                        name: "reserve".into(),
                        parameters: vec![Scalar::Text("once".into())]
                    })
                ),
                Ok(Outcome::Count(1))
            ));
            core::arch::wasm32::unreachable()
        }
        "134" => {
            matches!(query("count",Some("once")),Ok(Outcome::Rows(r)) if matches!(r.rows[0].as_slice(),[Scalar::Integer(1)]))
        }
        "135" => matches!(query("many", None), Err(ErrorCode::ResponseTooLarge)),
        "136" => matches!(
            query("slow", None),
            Err(ErrorCode::Protocol | ErrorCode::DeadlineExceeded)
        ),
        "137" => {
            matches!(http("/v1/error"),Ok(Outcome::Response(r)) if r.status==503)
                && matches!(http("/redirect"),Ok(Outcome::Response(r)) if r.status==302)
        }
        "138" => matches!(http("/large"), Err(ErrorCode::ResponseTooLarge)),
        "139" => {
            matches!(invoke("billing",Operation::Http(HttpRequest{path:"/v1/reservations".into(),
            body:Some(b"one".to_vec()),idempotency_key:Some("probe".into())})),Ok(Outcome::Response(r)) if r.status==200)
        }
        "140" => matches!(http("/slow"), Err(ErrorCode::DeadlineExceeded)),
        "141" => matches!(http("/allow"), Err(ErrorCode::QuotaExceeded)),
        "142" => {
            matches!(invoke("cache",Operation::Increment("atomic".into())),Ok(Outcome::Counter(n)) if n>0)
        }
        "143" => {
            let op = Operation::Http(HttpRequest {
                path: "/v1/reservations".into(),
                body: Some(b"uncertain".to_vec()),
                idempotency_key: Some("commit-drop".into()),
            });
            assert!(matches!(
                invoke("billing", op),
                Err(ErrorCode::UnknownOutcome)
            ));
            matches!(http("/v1/reservations/commit-drop"),Ok(Outcome::Response(r))
                if r.status==200 && r.body==br#"{"committed":true}"#)
        }
        "144" => matches!(
            invoke(
                "cache",
                Operation::Set(Entry {
                    key: "expires".into(),
                    value: vec![42],
                    ttl_ms: 20
                })
            ),
            Ok(Outcome::Stored)
        ),
        "145" => matches!(
            invoke("cache", Operation::Get("expires".into())),
            Ok(Outcome::Value(None))
        ),
        "146" => matches!(
            invoke("loss", Operation::Increment("lost".into())),
            Err(ErrorCode::UnknownOutcome)
        ),
        "147" => {
            matches!(invoke("cache",Operation::Get("lost".into())),Ok(Outcome::Value(Some(v))) if v==b"1")
        }
        "148" => matches!(
            invoke("loss", Operation::Get("lost".into())),
            Err(ErrorCode::Protocol)
        ),
        "154" => matches!(query("hold", None), Ok(Outcome::Rows(_))),
        "155" => matches!(query("compete", None), Err(ErrorCode::Protocol)),
        "156" => {
            matches!(query("held",None),Ok(Outcome::Rows(r)) if matches!(r.rows[0].as_slice(),[Scalar::Integer(1)]))
        }
        "157" => {
            matches!(query("encrypted",None),Ok(Outcome::Rows(r)) if matches!(r.rows[0].as_slice(),[Scalar::Boolean(true)]))
        }
        "158" => matches!(
            invoke("wrong", Operation::Get("lost".into())),
            Err(ErrorCode::Unavailable)
        ),
        _ => false,
    }
}
