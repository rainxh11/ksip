use std::{env, fs, path::Path};

fn collect(root: &Path, dir: &Path, sdk: &str, output: &mut String) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read template directory")
        .map(|entry| entry.expect("read template entry"))
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).expect("inspect template entry");
        assert!(
            !metadata.file_type().is_symlink(),
            "template symlinks are forbidden: {}",
            path.display()
        );
        let relative = path
            .strip_prefix(root)
            .expect("template path")
            .to_str()
            .expect("UTF-8 template path")
            .replace('\\', "/");
        if metadata.is_dir() {
            output.push_str(&format!(
                "Entry {{ sdk: {sdk:?}, path: {relative:?}, data: None }},\n"
            ));
            collect(root, &path, sdk, output);
        } else {
            assert!(
                metadata.is_file(),
                "unsupported template entry: {}",
                path.display()
            );
            let absolute = fs::canonicalize(&path).expect("canonical template path");
            output.push_str(&format!(
                "Entry {{ sdk: {sdk:?}, path: {relative:?}, data: Some(include_bytes!({:?})) }},\n",
                absolute.to_str().expect("UTF-8 path")
            ));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=templates");
    let mut output = String::from("static ENTRIES: &[Entry] = &[\n");
    for sdk in ["csharp", "rust", "go", "dart", "typescript"] {
        let root = Path::new("templates").join(sdk);
        let metadata = fs::symlink_metadata(&root).expect("staged template directory is required");
        assert!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "template root must be a directory"
        );
        assert!(
            root.join("wit/router.wit").is_file() && !root.join("stage.sh").exists(),
            "build the CLI using tools/ksip-routing/Dockerfile to stage the SDKs"
        );
        collect(&root, &root, sdk, &mut output);
    }
    output.push_str("];\n");
    fs::write(
        Path::new(&env::var_os("OUT_DIR").unwrap()).join("templates.rs"),
        output,
    )
    .expect("write embedded templates");
}
