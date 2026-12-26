use std::{
    env, fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
};

struct Entry {
    sdk: &'static str,
    path: &'static str,
    data: Option<&'static [u8]>,
}
include!(concat!(env!("OUT_DIR"), "/templates.rs"));

const HELP: &str = "Usage: ksip-routing --sdk <csharp|rust|go|dart|typescript> [destination]\n       ksip-routing --sdk <sdk> --out <destination>\n       ksip-routing --list | --help | --version\n";

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Version,
    List,
    Generate {
        sdk: &'static str,
        destination: PathBuf,
    },
}

fn canonical_sdk(s: &str) -> Option<&'static str> {
    match s {
        "csharp" | "cs" => Some("csharp"),
        "rust" => Some("rust"),
        "go" | "golang" => Some("go"),
        "dart" => Some("dart"),
        "typescript" | "ts" => Some("typescript"),
        _ => None,
    }
}

fn safe_path(value: &str) -> bool {
    if value.is_empty() || value.contains('\\') || value.starts_with('/') {
        return false;
    }
    value.split('/').all(|part| {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with('.')
            || part.starts_with('.')
        {
            return false;
        }
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        !reserved
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }) && Path::new(value)
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn parse(args: &[String]) -> Result<Command, String> {
    if args.len() == 1 {
        match args[0].as_str() {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" | "-V" => return Ok(Command::Version),
            "--list" => return Ok(Command::List),
            _ => {}
        }
    }
    let mut sdk = None;
    let mut destination: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sdk" => {
                i += 1;
                let value = args.get(i).ok_or("--sdk requires a value")?;
                if sdk.is_some() {
                    return Err("--sdk specified more than once".into());
                }
                sdk = Some(canonical_sdk(value).ok_or("unknown SDK")?);
            }
            "--out" | "--name" => {
                i += 1;
                let value = args.get(i).ok_or("destination option requires a value")?;
                if destination.replace(value.clone()).is_some() {
                    return Err("destination specified more than once".into());
                }
            }
            value if value.starts_with('-') => return Err(format!("unknown option: {value}")),
            value => {
                if destination.replace(value.to_owned()).is_some() {
                    return Err("destination specified more than once".into());
                }
            }
        }
        i += 1;
    }
    let sdk = sdk.ok_or("--sdk is required")?;
    let destination = destination.unwrap_or_else(|| format!("ksip-routing-{sdk}"));
    if !safe_path(&destination) {
        return Err("destination must be a safe relative path".into());
    }
    Ok(Command::Generate {
        sdk,
        destination: destination.into(),
    })
}

fn generate(base: &Path, destination: &Path, sdk: &str, entries: &[Entry]) -> io::Result<()> {
    let mut path = base.to_path_buf();
    let components: Vec<_> = destination.components().collect();
    for component in &components[..components.len() - 1] {
        path.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination ancestor must be a real directory",
            ));
        }
    }
    path.push(components.last().unwrap().as_os_str());
    fs::create_dir(&path)?;
    let result = (|| {
        for entry in entries.iter().filter(|entry| entry.sdk == sdk) {
            let target = path.join(entry.path);
            if let Some(data) = entry.data {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(target)?;
                file.write_all(data)?;
            } else {
                fs::create_dir(target)?;
            }
        }
        Ok(())
    })();
    if result.is_err() {
        if let Err(cleanup) = fs::remove_dir_all(&path) {
            return Err(io::Error::new(
                cleanup.kind(),
                format!("generation failed and cleanup failed: {cleanup}"),
            ));
        }
    }
    result
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match parse(&env::args().skip(1).collect::<Vec<_>>())? {
        Command::Help => print!("{HELP}"),
        Command::Version => println!("ksip-routing {}", env!("CARGO_PKG_VERSION")),
        Command::List => println!("csharp\nrust\ngo\ndart\ntypescript"),
        Command::Generate { sdk, destination } => {
            generate(Path::new("."), &destination, sdk, ENTRIES)?;
            println!("Created {}\n", destination.display());
            println!("cd ./{}", destination.display());
            println!("docker build --output type=local,dest=out .");
        }
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ksip-routing: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }
    #[test]
    fn aliases_and_defaults() {
        for (alias, sdk) in [("cs", "csharp"), ("golang", "go"), ("ts", "typescript")] {
            assert_eq!(
                parse(&args(&["--sdk", alias])).unwrap(),
                Command::Generate {
                    sdk,
                    destination: format!("ksip-routing-{sdk}").into()
                }
            );
        }
    }
    #[test]
    fn unsafe_and_invalid_arguments() {
        for path in [
            "",
            "/absolute",
            "../x",
            "a/../x",
            "a//b",
            "a\\b",
            "C:abc",
            ".hidden",
            "CON",
            "a/",
            "a b",
        ] {
            assert!(parse(&args(&["--sdk", "rust", path])).is_err(), "{path}");
        }
        for args in [
            vec![],
            vec!["--sdk"],
            vec!["--sdk", "unknown"],
            vec!["--sdk", "go", "one", "two"],
            vec!["--help", "other"],
        ] {
            assert!(parse(&self::args(&args)).is_err());
        }
    }
    #[test]
    fn generation_preserves_existing_and_cleans_failure() {
        let base = env::temp_dir().join(format!("ksip-routing-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let good = [Entry {
            sdk: "rust",
            path: "data",
            data: Some(b"\0binary"),
        }];
        generate(&base, Path::new("ok"), "rust", &good).unwrap();
        assert_eq!(fs::read(base.join("ok/data")).unwrap(), b"\0binary");
        assert!(generate(&base, Path::new("ok"), "rust", &good).is_err());
        let bad = [Entry {
            sdk: "rust",
            path: "missing/file",
            data: Some(b"x"),
        }];
        assert!(generate(&base, Path::new("failed"), "rust", &bad).is_err());
        assert!(!base.join("failed").exists());
        fs::remove_dir_all(base).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_ancestor() {
        use std::os::unix::fs::symlink;
        let base = env::temp_dir().join(format!("ksip-routing-link-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        symlink(".", base.join("link")).unwrap();
        assert!(generate(&base, Path::new("link/project"), "rust", &[]).is_err());
        fs::remove_dir_all(base).unwrap();
    }
}
