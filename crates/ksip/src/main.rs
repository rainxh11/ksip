#[cfg(feature = "browser-edge")]
mod access_server;
mod continuations;
mod logo;
mod reload;
mod server;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    logo::print();
    let _observation = ksip_observe::Service::from_env()?;
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--ws-config")) {
        #[cfg(feature = "browser-edge")]
        {
            let mut args = std::env::args_os().skip(2);
            let path = args.next().ok_or("missing --ws-config path")?;
            if args.next().is_some() {
                return Err("usage: ksip --ws-config PATH".into());
            }
            let logger = ksip::logging::Logger::from_env()?;
            return ksip_ws_edge::run(
                std::path::Path::new(&path),
                std::sync::Arc::new(move |event, method, status| {
                    let operation = (!method.is_empty()).then_some(method);
                    let field = status.map(|code| ("status", u64::from(code).into()));
                    logger.emit(
                        ksip::logging::Level::Info,
                        "SIPWS",
                        operation,
                        event,
                        field.as_slice(),
                    );
                }),
            );
        }
        #[cfg(not(feature = "browser-edge"))]
        return Err("--ws-config requires the browser-edge build feature".into());
    }
    server::run()
}
