use anyhow::{Context, Result};
use clap::Subcommand;
use std::io::{self, Write};
use std::path::PathBuf;
use usque_rs::{
    config::Config,
    register::{AccountDetails, AccountDevice, Api},
};

#[derive(Subcommand)]
pub enum AccountCommand {
    /// Show account details, including the license key if present.
    Info {
        /// Print a single JSON object.
        #[arg(long)]
        json: bool,
    },
    /// List devices bound to this account.
    Devices {
        /// Print a JSON array.
        #[arg(long)]
        json: bool,
    },
    /// Bind a WARP+ license and save it in the device configuration.
    #[command(group(clap::ArgGroup::new("source").required(true).args(["key", "license_file"])))]
    Set {
        /// Prefer --license-file to keep the key out of the process list.
        #[arg(value_name = "LICENSE-KEY")]
        key: Option<String>,
        /// Read a single license key from a private file (up to 255 bytes).
        #[arg(long, value_name = "FILE")]
        license_file: Option<PathBuf>,
    },
    /// Unbind the device and clear its saved license.
    Reset,
}

impl AccountCommand {
    pub async fn run(self, path: &str) -> Result<()> {
        let api = Api::new()?;
        match self {
            Self::Info { json } => {
                let info = api.account_info(&Config::load(path)?).await?;
                if json {
                    println!("{}", serde_json::to_string(&info)?);
                } else {
                    print_info(&mut io::stdout().lock(), &info)?;
                }
            }
            Self::Devices { json } => {
                let devices = api.account_devices(&Config::load(path)?).await?;
                if json {
                    println!("{}", serde_json::to_string(&devices)?);
                } else {
                    print_devices(&mut io::stdout().lock(), &devices)?;
                }
            }
            Self::Set { key, license_file } => {
                let license = if let Some(file) = license_file {
                    super::read_secret(&file, 255)?
                } else {
                    key.context("missing license key")?
                };
                api.update_license(path, Some(&license)).await?;
                log::info!("WARP license updated");
            }
            Self::Reset => {
                api.update_license(path, None).await?;
                log::info!("WARP license removed");
            }
        }
        Ok(())
    }
}

fn field(out: &mut impl Write, label: &str, value: &str) -> io::Result<()> {
    if !value.is_empty() {
        // Keep API-provided names on one line and out of terminal control sequences.
        let value = value.replace(char::is_control, " ");
        writeln!(out, "{label:28} {value}")?;
    }
    Ok(())
}

fn timestamp(out: &mut impl Write, label: &str, value: &str) -> io::Result<()> {
    if let Ok(time) = chrono::DateTime::parse_from_rfc3339(value) {
        writeln!(out, "{label:28} {}", time.format("%Y-%m-%d %H:%M:%S"))?;
    }
    Ok(())
}

fn print_info(out: &mut impl Write, info: &AccountDetails) -> io::Result<()> {
    field(out, "Account ID:", &info.id)?;
    field(out, "Type:", &info.account_type)?;
    timestamp(out, "Created:", &info.created)?;
    timestamp(out, "Updated:", &info.updated)?;
    timestamp(out, "Managed:", &info.managed)?;
    field(out, "Organization:", &info.organization)?;
    field(out, "Role:", &info.role)?;
    field(out, "License Key:", &info.license)?;
    if info.warp_plus {
        field(out, "WARP+:", "true")?;
    }
    for (label, count) in [
        ("Premium Data:", info.premium_data),
        ("Quota:", info.quota),
        ("Referral Count:", info.referral_count),
        (
            "Referral Renewal Countdown:",
            info.referral_renewal_countdown,
        ),
    ] {
        if count > 0 {
            writeln!(out, "{label:28} {count}")?;
        }
    }
    Ok(())
}

fn print_devices(out: &mut impl Write, devices: &[AccountDevice]) -> io::Result<()> {
    for (index, device) in devices.iter().enumerate() {
        writeln!(out, "Device #{}:", index + 1)?;
        field(out, "  ID:", &device.id)?;
        field(out, "  Type:", &device.device_type)?;
        field(out, "  Model:", &device.model)?;
        field(out, "  Name:", &device.name)?;
        timestamp(out, "  Created:", &device.created)?;
        timestamp(out, "  Activated:", &device.activated)?;
        field(
            out,
            "  Active:",
            if device.active { "true" } else { "false" },
        )?;
        field(out, "  Role:", &device.role)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_output_aligns_present_fields_and_formats_dates() {
        let info = AccountDetails {
            id: "team".into(),
            managed: "2026-01-02T12:34:56.123456789Z".into(),
            organization: "example".into(),
            ..AccountDetails::default()
        };
        let mut out = Vec::new();
        print_info(&mut out, &info).unwrap();
        let text = String::from_utf8(out).unwrap();
        let rows: Vec<_> = text.lines().map(|line| line.split_at(29)).collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].1, "team");
        assert_eq!(rows[1].1, "2026-01-02 12:34:56");
        assert_eq!(rows[2].1, "example");
    }

    #[test]
    fn device_names_cannot_inject_output_lines_or_terminal_escapes() {
        let device = AccountDevice {
            name: "example\n\x1b[0m".into(),
            ..AccountDevice::default()
        };
        let mut out = Vec::new();
        print_devices(&mut out, &[device]).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\x1b'));
        assert_eq!(text.lines().count(), 3);
        assert!(text.trim_end().ends_with("false"));
    }
}
