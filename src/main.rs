//! Command-line front end of the [`hd_patcher`] library.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, bail};
use clap::Parser;

use hd_patcher::progress::{self, Console, Progress};
use hd_patcher::signing::{self, SigningKey};

#[derive(Parser, Debug)]
#[command(
    name = "hd-patcher",
    about = "Patch a Hay Day APK to connect to a custom server/proxy"
)]
struct Args {
    /// Input APK path.
    #[arg(long)]
    apk: PathBuf,

    /// Output (patched, signed) APK path.
    #[arg(long, short = 'o')]
    out: PathBuf,

    /// Proxy/server host to redirect the client to.
    #[arg(long, default_value = "10.0.2.2")]
    host: String,

    /// Proxy/server port.
    #[arg(long, default_value_t = 9339)]
    port: u16,

    /// Replace the embedded server key (64 hex characters); x86, arm64-v8a and armeabi-v7a build 1598.
    #[arg(long)]
    server_public_key: Option<String>,

    /// Bypass the native private-IPv4 address filters in both game TCP connect
    /// paths. On x86 this wraps getaddrinfo; on ARM64 and ARMv7 it patches both
    /// filters while preserving their integrity-check bytes. Requires
    /// --server-public-key.
    #[arg(long)]
    allow_local_ranges: bool,

    /// x86, ARM64 and ARMv7: rewrite the native `/env_settings` bootstrap URL to
    /// this base (`scheme://host[:port]`). The path/query and format placeholders
    /// are preserved; the host:port must not be longer than the original. Requires
    /// --server-public-key. On ARM64 the checked region is extracted from the
    /// input library, copied and retargeted, and the integrity VM's failure-only
    /// trap is routed to its safe exit; on x86 the two `lea` refs are redirected;
    /// on ARMv7 the URL is written in the library's RX file gap and its loader
    /// function is retargeted to a pristine copy.
    #[arg(long)]
    bootstrap_url: Option<String>,

    /// Keep the saved login when the server kicks the client with a kind-9/14
    /// StatusNotice: flips the type-9 dialog-dismiss branch so OK/Cancel
    /// restarts without clearing the account id and token. Supported on x86,
    /// arm64-v8a and armeabi-v7a (on ARM the covering integrity region is
    /// copied and retargeted first). Enabled by default with --server-public-key.
    #[arg(long, conflicts_with = "no_keep_login_on_kick")]
    keep_login_on_kick: bool,

    /// Clear the saved login on a kind-9/14 kick (requires --server-public-key).
    #[arg(long)]
    no_keep_login_on_kick: bool,

    /// Install next to the original app instead of replacing it: changes the
    /// package name to com.supercell.hayday.v1_43_150 and the app name to
    /// "Hay Day 1.43.150".
    #[arg(long)]
    side_by_side: bool,

    /// PKCS#12 keystore to sign with (created with a new RSA key if absent).
    #[arg(long, default_value = "debug.keystore")]
    keystore: PathBuf,

    /// Keystore + key password (debug only).
    #[arg(long, default_value = signing::DEFAULT_PASSWORD)]
    storepass: String,

    /// Key alias.
    #[arg(long, default_value = signing::DEFAULT_ALIAS)]
    alias: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let started = Instant::now();
    let mut console = Console::new();

    let native = match args.server_public_key.as_deref() {
        Some(hex) => Some(hd_patcher::NativeOptions {
            key: hd_patcher::parse_key(hex)?,
            allow_local_ranges: args.allow_local_ranges,
            bootstrap_url: args.bootstrap_url.clone(),
            keep_login_on_kick: !args.no_keep_login_on_kick,
            disable_tagging: false,
        }),
        None => {
            if args.allow_local_ranges {
                bail!("--allow-local-ranges requires --server-public-key");
            }
            if args.bootstrap_url.is_some() {
                bail!("--bootstrap-url requires --server-public-key");
            }
            if args.keep_login_on_kick {
                bail!("--keep-login-on-kick requires --server-public-key");
            }
            if args.no_keep_login_on_kick {
                bail!("--no-keep-login-on-kick requires --server-public-key");
            }
            None
        }
    };

    println!("hd-patcher: {} -> {}", args.apk.display(), args.out.display());
    console.info(&format!("target {}:{}", args.host, args.port));

    let (key, created) = SigningKey::load_or_create(&args.keystore, &args.storepass, &args.alias)?;
    if created {
        console.info(&format!("generated a new signing key in {}", args.keystore.display()));
    }

    let options = hd_patcher::Options {
        host: args.host.clone(),
        port: args.port,
        native,
        identity: args.side_by_side.then(hd_patcher::AppIdentity::default),
    };
    hd_patcher::patch(&args.apk, &args.out, &options, &key, &mut console)?;

    println!(
        "\nDone in {}. Patched + signed APK: {}",
        progress::fmt_duration(started.elapsed()),
        args.out.display()
    );
    println!("Configured CSV endpoint: {}:{}", args.host, args.port);
    if let Some(base) = &args.bootstrap_url {
        println!("Bootstrap /env_settings will be fetched from {base}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kick_login_option_defaults_to_enabled_and_can_be_disabled() {
        let args = Args::try_parse_from(["hd-patcher", "--apk", "in.apk", "-o", "out.apk"])
            .unwrap();
        assert!(!args.no_keep_login_on_kick);

        let args = Args::try_parse_from([
            "hd-patcher", "--apk", "in.apk", "-o", "out.apk", "--no-keep-login-on-kick",
        ])
        .unwrap();
        assert!(args.no_keep_login_on_kick);
        assert!(Args::try_parse_from([
            "hd-patcher", "--apk", "in.apk", "-o", "out.apk", "--no-keep-login-on-kick",
            "--keep-login-on-kick",
        ])
        .is_err());
        assert!(hd_patcher::NativeOptions::default().keep_login_on_kick);
    }
}
