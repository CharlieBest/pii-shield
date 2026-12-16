use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use pii_shield::detect::DetectConfig;
use pii_shield::proxy::{app, Config};
use pii_shield::redact::{Mode, Redactor, Vault};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pii-shield",
    version,
    about = "Redact personal data before it reaches an LLM"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the OpenAI-compatible redacting proxy
    Serve {
        #[arg(short, long, default_value = "pii-shield.yaml")]
        config: PathBuf,
    },
    /// List PII found in a file (or stdin with "-"). Values are masked in the output.
    Scan {
        file: String,
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Print a redacted copy of a file (or stdin with "-")
    Redact {
        file: String,
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "mask")]
        mode: String,
    },
}

fn read_input(file: &str) -> Result<String> {
    if file == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s)
    } else {
        std::fs::read_to_string(file).with_context(|| format!("reading {file}"))
    }
}

fn detect_cfg(path: &Option<PathBuf>) -> Result<DetectConfig> {
    Ok(match path {
        Some(p) => {
            let c: Config = serde_yaml::from_str(&std::fs::read_to_string(p)?)?;
            c.detect
        }
        None => DetectConfig::default(),
    })
}

fn mask(v: &str) -> String {
    let n = v.chars().count();
    let keep: String = v.chars().take(2).collect();
    format!("{keep}{}", "*".repeat(n.saturating_sub(2).min(12)))
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Serve { config } => {
            let raw = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let cfg: Config = serde_yaml::from_str(&raw)?;
            let addr = cfg.listen.clone();
            eprintln!(
                "pii-shield on {addr} → {} (mode {:?}, blocking {:?})",
                cfg.upstream.base_url, cfg.mode, cfg.block
            );
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            axum::serve(listener, app(cfg)?).await?;
        }
        Cmd::Scan { file, config } => {
            let text = read_input(&file)?;
            let det = pii_shield::detect::Detector::new(&detect_cfg(&config)?)?;
            let findings = det.find(&text);
            for f in &findings {
                let line = text[..f.start].matches('\n').count() + 1;
                println!("line {line:<6} {:<10} {}", f.kind.label(), mask(&f.value));
            }
            eprintln!("{} findings", findings.len());
            if !findings.is_empty() {
                std::process::exit(1);
            }
        }
        Cmd::Redact { file, config, mode } => {
            let text = read_input(&file)?;
            let mode = match mode.as_str() {
                "token" => Mode::Token,
                "hash" => Mode::Hash,
                _ => Mode::Mask,
            };
            let r = Redactor {
                detector: pii_shield::detect::Detector::new(&detect_cfg(&config)?)?,
                mode,
                salt: "pii-shield".into(),
                block: vec![],
            };
            print!("{}", r.redact(&text, &mut Vault::default()).text);
        }
    }
    Ok(())
}
