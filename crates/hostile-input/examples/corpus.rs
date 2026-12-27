//! Writes the examples of each target to `DIRECTORY/TARGET/`, where the
//! coverage-guided fuzzer starts from.

use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let Some(root) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: corpus DIRECTORY");
        std::process::exit(2);
    };
    for t in invoker_hostile_input::TARGETS {
        let dir = root.join(t.name);
        std::fs::create_dir_all(&dir)?;
        for (i, example) in t.examples().iter().enumerate() {
            std::fs::write(dir.join(format!("example-{i}")), example)?;
        }
    }
    Ok(())
}
