use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const NODE_COMMANDS: [(&str, &str); 3] = [
    ("node-migrate", "db-migrate"),
    ("node-health", "health-json"),
    ("node-backup", "backup-verify"),
];

fn main() {
    let mut locale = "en-US".to_owned();
    let mut positional = Vec::new();
    for argument in env::args().skip(1) {
        if let Some(value) = argument.strip_prefix("--locale=") {
            locale = value.to_owned();
        } else {
            positional.push(argument);
        }
    }
    let command = positional.first().map_or("help", String::as_str);
    if let Some((_, node_command)) = NODE_COMMANDS.iter().find(|(cli, _)| *cli == command) {
        run_node_command(node_command, &positional[1..]);
    }
    let mut owned = Vec::new();
    for path in positional.iter().skip(1) {
        match fs::read_to_string(path) {
            Ok(source) => owned.push((path.clone(), source)),
            Err(error) => {
                eprintln!(
                    "{}",
                    aipc_localization::message(
                        &locale,
                        "cli",
                        "error.read-file",
                        &[("detail", &error.to_string())]
                    )
                );
                std::process::exit(66);
            }
        }
    }
    let borrowed: Vec<(&str, &str)> = owned
        .iter()
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect();
    let output = aipc_cli::execute(command, &locale, &borrowed);
    if !output.stdout.is_empty() {
        print!("{}", output.stdout);
    }
    if !output.stderr.is_empty() {
        eprintln!("{}", output.stderr);
    }
    std::process::exit(output.exit_code);
}

fn run_node_command(command: &str, arguments: &[String]) -> ! {
    let node_path = locate_node().unwrap_or_else(|| {
        eprintln!(
            "aipc-node executable not found; set AIPC_NODE_PATH (or AIPC_DEV_WORKSPACE_ROOT in development) or install it beside aipc-cli"
        );
        std::process::exit(69);
    });
    let status = Command::new(&node_path)
        .arg(command)
        .args(arguments)
        .status()
        .unwrap_or_else(|error| {
            eprintln!("could not start {}: {error}", node_path.display());
            std::process::exit(69);
        });
    std::process::exit(status.code().unwrap_or(70));
}

const DEV_WORKSPACE_ROOT_ENV: &str = "AIPC_DEV_WORKSPACE_ROOT";
const REFERENCE_LAYOUT_MARKER: &str = "aipc.reference-edition.layout.";

fn node_executable_name() -> &'static str {
    if cfg!(windows) {
        "aipc-node.exe"
    } else {
        "aipc-node"
    }
}

fn locate_node() -> Option<PathBuf> {
    let current = env::current_exe().ok()?;
    locate_node_from(&current, |name| env::var_os(name))
}

fn locate_node_from(
    current_exe: &Path,
    get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(configured) = get_env("AIPC_NODE_PATH").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(configured);
        return (path.is_absolute() && path.is_file()).then_some(path);
    }

    let file_name = node_executable_name();
    let base_dir = current_exe.parent()?;

    let adjacent = base_dir.join(file_name);
    if adjacent.is_file() {
        return Some(adjacent);
    }

    if let Some(bundled) = locate_node_in_recognized_bundle(base_dir, file_name) {
        return Some(bundled);
    }

    if let Some(dev_root) = get_env(DEV_WORKSPACE_ROOT_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        && is_verified_dev_workspace(&dev_root)
    {
        let dev_candidate = dev_root.join("target").join("debug").join(file_name);
        if dev_candidate.is_file() {
            return Some(dev_candidate);
        }
    }

    None
}

fn locate_node_in_recognized_bundle(base_dir: &Path, file_name: &str) -> Option<PathBuf> {
    let components_dir = base_dir.parent()?;
    if !components_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("components"))
    {
        return None;
    }

    let bundle_root = components_dir.parent()?;
    let layout_manifest = bundle_root.join("manifests").join("PACKAGE-LAYOUT.json");
    let manifest_text = fs::read_to_string(layout_manifest).ok()?;
    if !manifest_text.contains(REFERENCE_LAYOUT_MARKER) {
        return None;
    }

    let candidate = bundle_root.join("components").join("node").join(file_name);
    candidate.is_file().then_some(candidate)
}

fn is_verified_dev_workspace(dev_root: &Path) -> bool {
    dev_root.is_absolute()
        && dev_root.is_dir()
        && dev_root.join(".git").exists()
        && dev_root.join("Cargo.toml").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = env::temp_dir().join(format!(
                "aipc-cli-locator-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn locate_node_never_loads_ancestral_target_debug() {
        let tmp = TempDirGuard::new("ancestral");
        let ancestral_node = tmp
            .0
            .join("target")
            .join("debug")
            .join(node_executable_name());
        fs::create_dir_all(ancestral_node.parent().expect("parent")).expect("create target/debug");
        fs::write(&ancestral_node, b"fake").expect("write fake node");

        let cli_exe = tmp.0.join("nested").join("bin").join("aipc-cli.exe");
        fs::create_dir_all(cli_exe.parent().expect("parent")).expect("create nested/bin");
        fs::write(&cli_exe, b"cli").expect("write fake cli");

        assert_eq!(locate_node_from(&cli_exe, |_| None), None);
    }

    #[test]
    fn locate_node_fails_closed_on_relative_env_var_even_when_adjacent_exists() {
        let tmp = TempDirGuard::new("relative-env");
        let bin_dir = tmp.0.join("bin");
        fs::create_dir_all(&bin_dir).expect("create bin");
        let cli_exe = bin_dir.join("aipc-cli.exe");
        let adjacent = bin_dir.join(node_executable_name());
        fs::write(&cli_exe, b"cli").expect("write cli");
        fs::write(&adjacent, b"node").expect("write adjacent node");

        let resolved = locate_node_from(&cli_exe, |name| {
            (name == "AIPC_NODE_PATH").then(|| std::ffi::OsString::from("relative\\aipc-node.exe"))
        });
        assert_eq!(resolved, None);

        let adjacent_resolved = locate_node_from(&cli_exe, |_| None);
        assert_eq!(adjacent_resolved, Some(adjacent));
    }

    #[test]
    fn locate_node_accepts_only_recognized_bundle_sibling_and_verified_dev_root() {
        let tmp = TempDirGuard::new("bundle-and-dev");
        let unverified_bundle = tmp.0.join("unverified");
        let unverified_cli = unverified_bundle
            .join("components")
            .join("cli")
            .join("aipc-cli.exe");
        let unverified_node = unverified_bundle
            .join("components")
            .join("node")
            .join(node_executable_name());
        fs::create_dir_all(unverified_cli.parent().expect("parent")).expect("create cli dir");
        fs::create_dir_all(unverified_node.parent().expect("parent")).expect("create node dir");
        fs::write(&unverified_cli, b"cli").expect("write cli");
        fs::write(&unverified_node, b"node").expect("write node");
        assert_eq!(locate_node_from(&unverified_cli, |_| None), None);

        let manifest_dir = unverified_bundle.join("manifests");
        fs::create_dir_all(&manifest_dir).expect("create manifests");
        fs::write(
            manifest_dir.join("PACKAGE-LAYOUT.json"),
            r#"{"schemaVersion":"aipc.reference-edition.layout.v1"}"#,
        )
        .expect("write manifest");
        assert_eq!(
            locate_node_from(&unverified_cli, |_| None),
            Some(unverified_node)
        );

        let dev_root = tmp.0.join("dev-repo");
        let isolated_cli = tmp.0.join("isolated").join("aipc-cli.exe");
        fs::create_dir_all(isolated_cli.parent().expect("parent")).expect("create isolated");
        fs::write(&isolated_cli, b"cli").expect("write cli");
        let dev_node = dev_root
            .join("target")
            .join("debug")
            .join(node_executable_name());
        fs::create_dir_all(dev_node.parent().expect("parent")).expect("create dev target");
        fs::write(&dev_node, b"node").expect("write dev node");

        // Missing .git and Cargo.toml -> rejected
        assert_eq!(
            locate_node_from(&isolated_cli, |name| {
                (name == DEV_WORKSPACE_ROOT_ENV).then(|| dev_root.as_os_str().to_os_string())
            }),
            None
        );

        fs::create_dir_all(dev_root.join(".git")).expect("create .git");
        fs::write(dev_root.join("Cargo.toml"), "[workspace]").expect("write Cargo.toml");
        assert_eq!(
            locate_node_from(&isolated_cli, |name| {
                (name == DEV_WORKSPACE_ROOT_ENV).then(|| dev_root.as_os_str().to_os_string())
            }),
            Some(dev_node)
        );
    }
}
