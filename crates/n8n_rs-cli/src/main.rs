#![forbid(unsafe_code)]

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "n8n-rs",
    version,
    about = "High-throughput Rust workflow execution engine compatible with n8n JSON workflow graphs."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("n8n-rs targeting compatibility with n8n-io/n8n (TypeScript/Node.js)");
    } else {
        println!("n8n-rs v0.1.0 — run `cargo run -p n8n_rs-parity -- verify` for the differential parity harness.");
    }
}
