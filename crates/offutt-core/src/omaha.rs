use std::io::Cursor;

use chrono::{DateTime, NaiveDate, Utc};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, Event};
use quick_xml::{Reader, Writer};
use sha2::{Digest, Sha256};

use crate::catalog::{normalize_channel_name, Catalog, PayloadArtifact};
use crate::crypto::SigningProfile;
use crate::error::{OffuttError, Result};
use crate::storage::StorageBackend;
use crate::version::ReleaseVersion;

pub const MAX_OMAHA_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_OMAHA_APPS: usize = 16;
const MAX_XML_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmahaRequest {
    pub protocol: String,
    pub updater: Option<String>,
    pub updater_version: Option<String>,
    pub os_platform: Option<String>,
    pub os_version: Option<String>,
    pub apps: Vec<OmahaAppRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmahaAppRequest {
    pub app_id: String,
    pub version: String,
    pub track: Option<String>,
    pub board: Option<String>,
    pub cohort: Option<String>,
    pub delta_okay: bool,
    pub has_updatecheck: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateDirective {
    pub app_id: String,
    pub target_version: String,
    pub codebase_url: String,
    pub payload: PayloadArtifact,
    pub max_days_to_scatter: u32,
    pub deadline: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmahaAppOutcome {
    UpdateAvailable(Box<UpdateDirective>),
    NoUpdate { app_id: String },
    UnknownApplication { app_id: String },
}

pub fn parse_omaha_request(xml: &str) -> Result<OmahaRequest> {
    parse_omaha_request_with_limit(xml, MAX_OMAHA_REQUEST_BYTES)
}

pub fn parse_omaha_request_with_limit(xml: &str, max_bytes: usize) -> Result<OmahaRequest> {
    if xml.len() > max_bytes {
        return Err(OffuttError::PayloadTooLarge);
    }
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Err(OffuttError::InvalidOmahaXml("empty request body".into()));
    }
    let upper_check = trimmed.to_ascii_uppercase();
    if upper_check.contains("<!DOCTYPE") || upper_check.contains("<!ENTITY") {
        return Err(OffuttError::InvalidOmahaXml(
            "DTD and entity declarations are prohibited".into(),
        ));
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(true);

    let mut protocol: Option<String> = None;
    let mut updater: Option<String> = None;
    let mut updater_version: Option<String> = None;
    let mut os_platform: Option<String> = None;
    let mut os_version: Option<String> = None;
    let mut apps: Vec<OmahaAppRequest> = Vec::new();
    let mut current_app: Option<OmahaAppRequest> = None;
    let mut depth: usize = 0;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(OffuttError::InvalidOmahaXml("XML nesting exceeds maximum depth".into()));
                }
                let tag = e.name().as_ref().to_owned();
                if tag == "app" {
                    if current_app.is_some() {
                        return Err(OffuttError::InvalidOmahaXml(
                            "nested <app> elements are prohibited".into(),
                        ));
                    }
                    if apps.len() >= MAX_OMAHA_APPS {
                        return Err(OffuttError::InvalidOmahaXml(format!(
                            "request exceeds maximum of {MAX_OMAHA_APPS} <app> elements"
                        )));
                    }
                }
                handle_element_attrs(
                    &tag,
                    &e,
                    &mut protocol,
                    &mut updater,
                    &mut updater_version,
                    &mut os_platform,
                    &mut os_version,
                    &mut current_app,
                )?;
            }
            Ok(Event::Empty(e)) => {
                if depth + 1 > MAX_XML_DEPTH {
                    return Err(OffuttError::InvalidOmahaXml("XML nesting exceeds maximum depth".into()));
                }
                let tag = e.name().as_ref().to_owned();
                let was_app = tag == "app";
                if was_app {
                    if current_app.is_some() {
                        return Err(OffuttError::InvalidOmahaXml(
                            "nested <app> elements are prohibited".into(),
                        ));
                    }
                    if apps.len() >= MAX_OMAHA_APPS {
                        return Err(OffuttError::InvalidOmahaXml(format!(
                            "request exceeds maximum of {MAX_OMAHA_APPS} <app> elements"
                        )));
                    }
                }
                handle_element_attrs(
                    &tag,
                    &e,
                    &mut protocol,
                    &mut updater,
                    &mut updater_version,
                    &mut os_platform,
                    &mut os_version,
                    &mut current_app,
                )?;
                if was_app {
                    if let Some(app) = current_app.take() {
                        apps.push(app);
                    }
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                if e.name().as_ref() == "app" {
                    if let Some(app) = current_app.take() {
                        apps.push(app);
                    }
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(OffuttError::InvalidOmahaXml("DTD declarations are prohibited".into()));
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(OffuttError::Xml(e)),
        }
    }

    let protocol =
        protocol.ok_or_else(|| OffuttError::InvalidOmahaXml("missing <request protocol=\"...\"> element".into()))?;
    if protocol != "3.0" {
        return Err(OffuttError::InvalidOmahaXml(format!(
            "unsupported Omaha protocol '{protocol}' (expected '3.0')"
        )));
    }
    if apps.is_empty() {
        return Err(OffuttError::InvalidOmahaXml(
            "request contained no <app> elements".into(),
        ));
    }

    Ok(OmahaRequest {
        protocol,
        updater,
        updater_version,
        os_platform,
        os_version,
        apps,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_element_attrs(
    tag: &str,
    e: &quick_xml::events::BytesStart<'_>,
    protocol: &mut Option<String>,
    updater: &mut Option<String>,
    updater_version: &mut Option<String>,
    os_platform: &mut Option<String>,
    os_version: &mut Option<String>,
    current_app: &mut Option<OmahaAppRequest>,
) -> Result<()> {
    match tag {
        "request" => {
            for attr in e.attributes() {
                let attr = attr.map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?;
                let val = attr
                    .normalized_value(quick_xml::XmlVersion::Explicit1_0)
                    .map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?
                    .into_owned();
                match attr.key.as_ref() {
                    "protocol" => *protocol = Some(val),
                    "updater" => *updater = Some(val),
                    "updaterversion" => *updater_version = Some(val),
                    _ => {}
                }
            }
        }
        "os" => {
            for attr in e.attributes() {
                let attr = attr.map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?;
                let val = attr
                    .normalized_value(quick_xml::XmlVersion::Explicit1_0)
                    .map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?
                    .into_owned();
                match attr.key.as_ref() {
                    "platform" => *os_platform = Some(val),
                    "version" => *os_version = Some(val),
                    _ => {}
                }
            }
        }
        "app" => {
            let mut app_id: Option<String> = None;
            let mut version: Option<String> = None;
            let mut track: Option<String> = None;
            let mut board: Option<String> = None;
            let mut cohort: Option<String> = None;
            let mut delta_okay = false;

            for attr in e.attributes() {
                let attr = attr.map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?;
                let val = attr
                    .normalized_value(quick_xml::XmlVersion::Explicit1_0)
                    .map_err(|err| OffuttError::InvalidOmahaXml(err.to_string()))?
                    .into_owned();
                match attr.key.as_ref() {
                    "appid" => app_id = Some(val),
                    "version" => version = Some(val),
                    "track" => track = Some(val),
                    "board" => board = Some(val),
                    "cohort" => cohort = Some(val),
                    "delta_okay" => {
                        delta_okay = val.eq_ignore_ascii_case("true") || val == "1";
                    }
                    _ => {}
                }
            }

            let app_id =
                app_id.ok_or_else(|| OffuttError::InvalidOmahaXml("missing appid attribute on <app>".into()))?;
            let version =
                version.ok_or_else(|| OffuttError::InvalidOmahaXml("missing version attribute on <app>".into()))?;

            *current_app = Some(OmahaAppRequest {
                app_id,
                version,
                track,
                board,
                cohort,
                delta_okay,
                has_updatecheck: false,
            });
        }
        "updatecheck" => {
            if let Some(app) = current_app.as_mut() {
                app.has_updatecheck = true;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn resolve_update(
    catalog: &Catalog,
    app: &OmahaAppRequest,
    storage: &StorageBackend,
    _now: DateTime<Utc>,
) -> OmahaAppOutcome {
    if !app.app_id.eq_ignore_ascii_case(&catalog.app_id) {
        return OmahaAppOutcome::UnknownApplication {
            app_id: app.app_id.clone(),
        };
    }

    if !app.has_updatecheck {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    }

    if let Some(ref req_board) = app.board {
        if !req_board.trim().is_empty() && !req_board.eq_ignore_ascii_case(&catalog.board) {
            return OmahaAppOutcome::NoUpdate {
                app_id: app.app_id.clone(),
            };
        }
    }

    let channel_name = normalize_channel_name(app.track.as_deref().unwrap_or("stable"));
    let Some(channel) = catalog.channels.get(&channel_name) else {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    };

    let Some(ref latest_ver_str) = channel.latest_version else {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    };
    let Some(release) = channel.releases.get(latest_ver_str) else {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    };

    let Ok(client_version) = ReleaseVersion::parse(&app.version) else {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    };
    let Ok(latest_version) = ReleaseVersion::parse(latest_ver_str) else {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    };

    // Enforce anti-rollback floor on target release.
    if let Some(ref min_ver_str) = channel.min_allowed_version {
        if let Ok(min_ver) = ReleaseVersion::parse(min_ver_str) {
            if latest_version < min_ver {
                return OmahaAppOutcome::NoUpdate {
                    app_id: app.app_id.clone(),
                };
            }
        }
    }

    // Never downgrade or re-offer current version.
    if client_version >= latest_version {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    }

    // Privacy-preserving deterministic staged rollout gating (no client tracking).
    if release.rollout_percentage == 0 {
        return OmahaAppOutcome::NoUpdate {
            app_id: app.app_id.clone(),
        };
    }
    if release.rollout_percentage < 100 {
        let bucket = rollout_bucket(latest_ver_str, app.cohort.as_deref().unwrap_or("default"));
        if bucket >= release.rollout_percentage {
            return OmahaAppOutcome::NoUpdate {
                app_id: app.app_id.clone(),
            };
        }
    }

    // Prefer delta payload when client supports delta, a delta exists from client_version,
    // and client_version is not below min_allowed_version.
    let allow_delta_from_client = match channel.min_allowed_version {
        Some(ref min_ver_str) => ReleaseVersion::parse(min_ver_str)
            .map(|min_ver| client_version >= min_ver)
            .unwrap_or(false),
        None => true,
    };

    let payload = if app.delta_okay && allow_delta_from_client {
        // Exact trimmed string match only: v2 Ed25519 + ML-DSA-87 payload signatures
        // bind the literal source_version string, so semantic fallback (e.g.
        // "2026.12.04" -> "2026.12.04.0") would fail verification on the device.
        let trimmed_ver = app.version.trim();
        release
            .delta_payloads
            .get(trimmed_ver)
            .cloned()
            .unwrap_or_else(|| release.full_payload.clone())
    } else {
        release.full_payload.clone()
    };

    OmahaAppOutcome::UpdateAvailable(Box::new(UpdateDirective {
        app_id: app.app_id.clone(),
        target_version: release.version.clone(),
        codebase_url: storage.codebase_url(),
        payload,
        max_days_to_scatter: release.max_days_to_scatter,
        deadline: release.deadline.clone(),
    }))
}

fn rollout_bucket(version: &str, cohort: &str) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(version.as_bytes());
    hasher.update(b":");
    hasher.update(cohort.as_bytes());
    let digest = hasher.finalize();
    // Map a 64-bit uniform hash prefix onto 0..100 via multiply-high (bias < 2^-64,
    // avoiding the 50% skew of `digest[0] % 100`).
    let word = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    u8::try_from((u128::from(word) * 100) >> 64).unwrap_or(99)
}

/// Offline-signed freshness statement attached to every `<updatecheck>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessAttrs {
    pub epoch: u64,
    pub expires_at_unix: i64,
    pub signing_profile: Option<SigningProfile>,
    pub signature_ed25519: Option<String>,
    pub signature_p384: Option<String>,
    pub signature_ml_dsa_87: String,
}

impl FreshnessAttrs {
    pub fn from_envelope(envelope: &crate::catalog::SignedCatalogEnvelope, catalog: &crate::catalog::Catalog) -> Self {
        Self {
            epoch: catalog.epoch,
            expires_at_unix: catalog.expires_at.timestamp(),
            signing_profile: envelope.signing_profile,
            signature_ed25519: envelope.freshness_signature_ed25519.clone(),
            signature_p384: envelope.freshness_signature_p384.clone(),
            signature_ml_dsa_87: envelope.freshness_signature_ml_dsa_87.clone(),
        }
    }

    fn push_to(&self, el: &mut BytesStart<'_>, epoch: &str, expires: &str) {
        el.push_attribute(("OffuttEpoch", epoch));
        el.push_attribute(("OffuttExpires", expires));
        if let Some(profile) = self.signing_profile {
            el.push_attribute(("OffuttProfile", profile.omaha_attr()));
        }
        if let Some(ref sig_ed) = self.signature_ed25519 {
            el.push_attribute(("OffuttFreshnessEd25519", sig_ed.as_str()));
        }
        if let Some(ref sig_p384) = self.signature_p384 {
            el.push_attribute(("OffuttFreshnessP384", sig_p384.as_str()));
        }
        el.push_attribute(("OffuttFreshnessMlDsa87", self.signature_ml_dsa_87.as_str()));
    }
}

pub fn render_omaha_response(
    outcomes: &[OmahaAppOutcome],
    freshness: Option<&FreshnessAttrs>,
    now: DateTime<Utc>,
) -> Result<String> {
    let fresh_epoch = freshness.map(|f| f.epoch.to_string()).unwrap_or_default();
    let fresh_expires = freshness.map(|f| f.expires_at_unix.to_string()).unwrap_or_default();
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;

    let mut resp = BytesStart::new("response");
    resp.push_attribute(("protocol", "3.0"));
    resp.push_attribute(("server", "offutt"));
    writer.write_event(Event::Start(resp))?;

    let epoch = NaiveDate::from_ymd_opt(2007, 1, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    let elapsed = (now - epoch).max(chrono::Duration::zero());
    let elapsed_days = elapsed.num_days().to_string();
    let elapsed_seconds = (now.timestamp().rem_euclid(86_400)).to_string();

    let mut daystart = BytesStart::new("daystart");
    daystart.push_attribute(("elapsed_days", elapsed_days.as_str()));
    daystart.push_attribute(("elapsed_seconds", elapsed_seconds.as_str()));
    writer.write_event(Event::Empty(daystart))?;

    for outcome in outcomes {
        match outcome {
            OmahaAppOutcome::UnknownApplication { app_id } => {
                let mut app = BytesStart::new("app");
                app.push_attribute(("appid", app_id.as_str()));
                app.push_attribute(("status", "error-unknownApplication"));
                writer.write_event(Event::Empty(app))?;
            }
            OmahaAppOutcome::NoUpdate { app_id } => {
                let mut app = BytesStart::new("app");
                app.push_attribute(("appid", app_id.as_str()));
                app.push_attribute(("status", "ok"));
                writer.write_event(Event::Start(app))?;

                let mut uc = BytesStart::new("updatecheck");
                uc.push_attribute(("status", "noupdate"));
                if let Some(f) = freshness {
                    f.push_to(&mut uc, &fresh_epoch, &fresh_expires);
                }
                writer.write_event(Event::Empty(uc))?;

                writer.write_event(Event::End(BytesEnd::new("app")))?;
            }
            OmahaAppOutcome::UpdateAvailable(dir) => {
                let mut app = BytesStart::new("app");
                app.push_attribute(("appid", dir.app_id.as_str()));
                app.push_attribute(("status", "ok"));
                writer.write_event(Event::Start(app))?;

                let mut uc = BytesStart::new("updatecheck");
                uc.push_attribute(("status", "ok"));
                if let Some(f) = freshness {
                    f.push_to(&mut uc, &fresh_epoch, &fresh_expires);
                }
                writer.write_event(Event::Start(uc))?;

                writer.write_event(Event::Start(BytesStart::new("urls")))?;
                let mut url = BytesStart::new("url");
                url.push_attribute(("codebase", dir.codebase_url.as_str()));
                writer.write_event(Event::Empty(url))?;
                writer.write_event(Event::End(BytesEnd::new("urls")))?;

                let mut manifest = BytesStart::new("manifest");
                manifest.push_attribute(("version", dir.target_version.as_str()));
                writer.write_event(Event::Start(manifest))?;

                writer.write_event(Event::Start(BytesStart::new("packages")))?;
                let size_str = dir.payload.size.to_string();
                // ChromiumOS update_engine (OmahaRequestAction::CheckForRepeatedFpValues) compares
                // `package.fp == params->last_fp()` and rejects an omitted/empty `fp` against an
                // empty initial `last_fp` with `ErrorCode::kRepeatedFpFromOmahaError`. Emit `1.<sha256_hex>`
                // using only the public payload digest to preserve privacy guarantees.
                let fp = format!("1.{}", dir.payload.sha256_hex);
                let mut pkg = BytesStart::new("package");
                pkg.push_attribute(("name", dir.payload.filename.as_str()));
                // ChromiumOS update_engine decodes `hash_sha256` with
                // base::HexStringToBytes (omaha_response_handler_action.cc), so
                // this attribute MUST be lowercase hex, not Base64.
                pkg.push_attribute(("hash_sha256", dir.payload.sha256_hex.as_str()));
                pkg.push_attribute(("fp", fp.as_str()));
                pkg.push_attribute(("size", size_str.as_str()));
                pkg.push_attribute(("required", "true"));
                writer.write_event(Event::Empty(pkg))?;
                writer.write_event(Event::End(BytesEnd::new("packages")))?;

                writer.write_event(Event::Start(BytesStart::new("actions")))?;
                let meta_size = dir.payload.metadata_size.to_string();
                let is_delta = if dir.payload.is_delta { "true" } else { "false" };
                let scatter = dir.max_days_to_scatter.to_string();
                let mut action = BytesStart::new("action");
                action.push_attribute(("event", "postinstall"));
                action.push_attribute(("ChromeOSVersion", dir.target_version.as_str()));
                action.push_attribute(("sha256", dir.payload.sha256_b64.as_str()));
                action.push_attribute(("MetadataSize", meta_size.as_str()));
                action.push_attribute(("MetadataSignatureRsa", dir.payload.metadata_signature_rsa.as_str()));
                action.push_attribute(("IsDeltaPayload", is_delta));
                action.push_attribute(("MaxDaysToScatter", scatter.as_str()));
                action.push_attribute(("DisablePayloadBackoff", "false"));
                action.push_attribute(("OffuttSha512", dir.payload.sha512_b64.as_str()));
                if let Some(ref ed_sig) = dir.payload.payload_signature_ed25519 {
                    action.push_attribute(("OffuttSignatureEd25519", ed_sig.as_str()));
                }
                if let Some(ref p384_sig) = dir.payload.payload_signature_p384 {
                    action.push_attribute(("OffuttSignatureP384", p384_sig.as_str()));
                }
                action.push_attribute((
                    "OffuttSignatureMlDsa87",
                    dir.payload.payload_signature_ml_dsa_87.as_str(),
                ));
                if let Some(ref deadline) = dir.deadline {
                    action.push_attribute(("deadline", deadline.as_str()));
                }
                writer.write_event(Event::Empty(action))?;
                writer.write_event(Event::End(BytesEnd::new("actions")))?;

                writer.write_event(Event::End(BytesEnd::new("manifest")))?;
                writer.write_event(Event::End(BytesEnd::new("updatecheck")))?;
                writer.write_event(Event::End(BytesEnd::new("app")))?;
            }
        }
    }

    writer.write_event(Event::End(BytesEnd::new("response")))?;

    let bytes = writer.into_inner().into_inner();
    String::from_utf8(bytes).map_err(|e| OffuttError::InvalidOmahaXml(format!("UTF-8 encoding error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ChannelState, ReleaseEntry, DEFAULT_APP_ID, DEFAULT_BOARD};
    use chrono::Duration;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn sample_catalog() -> Catalog {
        let now = Utc::now();
        let mut cat = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "RSA_PUB".to_string(),
            now,
            now + Duration::hours(24),
        );

        let full = PayloadArtifact {
            filename: "titaniumos-2026.12.05.0-full.bin".into(),
            size: 1_048_576,
            sha256_b64: "AAAA".into(),
            sha256_hex: "0000".into(),
            sha512_b64: "AAAA512".into(),
            sha512_hex: "0000512".into(),
            metadata_size: 4096,
            metadata_signature_rsa: "RSASIG_FULL".into(),
            payload_signature_ed25519: Some("EDSIG_FULL".into()),
            payload_signature_p384: None,
            payload_signature_ml_dsa_87: "PQCSIG_FULL".into(),
            is_delta: false,
            source_version: None,
        };
        let delta = PayloadArtifact {
            filename: "titaniumos-2026.12.04.0-to-2026.12.05.0-delta.bin".into(),
            size: 131_072,
            sha256_b64: "BBBB".into(),
            sha256_hex: "1111".into(),
            sha512_b64: "BBBB512".into(),
            sha512_hex: "1111512".into(),
            metadata_size: 2048,
            metadata_signature_rsa: "RSASIG_DELTA".into(),
            payload_signature_ed25519: Some("EDSIG_DELTA".into()),
            payload_signature_p384: None,
            payload_signature_ml_dsa_87: "PQCSIG_DELTA".into(),
            is_delta: true,
            source_version: Some("2026.12.04.0".into()),
        };

        let mut delta_map = BTreeMap::new();
        delta_map.insert("2026.12.04.0".into(), delta);

        let mut releases = BTreeMap::new();
        releases.insert(
            "2026.12.05.0".into(),
            ReleaseEntry {
                version: "2026.12.05.0".into(),
                published_at: now,
                rollout_percentage: 100,
                max_days_to_scatter: 7,
                deadline: None,
                full_payload: full,
                delta_payloads: delta_map,
                release_notes_url: None,
            },
        );

        cat.channels.insert(
            "stable".into(),
            ChannelState {
                name: "stable".into(),
                latest_version: Some("2026.12.05.0".into()),
                min_allowed_version: Some("2026.12.02.0".into()),
                releases,
            },
        );
        cat
    }

    #[test]
    fn parses_omaha_request_and_blocks_dtd() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<request protocol="3.0" updater="ChromeOSUpdateEngine" updaterversion="0.1.0.0">
  <os version="Indy" platform="ChromeOS"/>
  <app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" version="2026.12.04.0" track="stable-channel" board="amd64-titanium" delta_okay="true">
    <updatecheck/>
  </app>
</request>"#;
        let parsed = parse_omaha_request(xml).unwrap();
        assert_eq!(parsed.protocol, "3.0");
        assert_eq!(parsed.apps.len(), 1);
        assert!(parsed.apps[0].delta_okay);
        assert!(parsed.apps[0].has_updatecheck);

        let dtd = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><request protocol="3.0"><app appid="a" version="1"><updatecheck/></app></request>"#;
        assert!(parse_omaha_request(dtd).is_err());

        // Reject nested <app> elements
        let nested = r#"<request protocol="3.0"><app appid="a" version="1"><updatecheck/><app appid="b" version="1"/></app></request>"#;
        assert!(parse_omaha_request(nested).is_err());

        // Reject requests exceeding MAX_OMAHA_APPS
        let mut many = String::from(r#"<request protocol="3.0">"#);
        for i in 0..=MAX_OMAHA_APPS {
            many.push_str(&format!(r#"<app appid="a{i}" version="1"><updatecheck/></app>"#));
        }
        many.push_str("</request>");
        assert!(parse_omaha_request(&many).is_err());

        // Custom limit honors configured upper bound (both smaller and larger than default 64 KiB)
        assert!(matches!(
            parse_omaha_request_with_limit(xml, 16),
            Err(OffuttError::PayloadTooLarge)
        ));
        let padded = format!("{}{xml}", " ".repeat(MAX_OMAHA_REQUEST_BYTES + 128));
        assert!(matches!(
            parse_omaha_request(&padded),
            Err(OffuttError::PayloadTooLarge)
        ));
        let parsed_large = parse_omaha_request_with_limit(&padded, padded.len()).unwrap();
        assert_eq!(parsed_large.protocol, "3.0");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn resolves_delta_full_noupdate_and_anti_rollback() {
        let cat = sample_catalog();
        let storage = StorageBackend::LocalFs {
            root_dir: PathBuf::from("/tmp"),
            public_base_url: "https://offutt.ca".into(),
        };
        let now = Utc::now();

        // Delta match
        let req_delta = OmahaAppRequest {
            app_id: DEFAULT_APP_ID.into(),
            version: "2026.12.04.0".into(),
            track: Some("stable-channel".into()),
            board: Some("amd64-titanium".into()),
            cohort: None,
            delta_okay: true,
            has_updatecheck: true,
        };
        match resolve_update(&cat, &req_delta, &storage, now) {
            OmahaAppOutcome::UpdateAvailable(dir) => {
                assert!(dir.payload.is_delta);
                assert_eq!(dir.target_version, "2026.12.05.0");
                let xml = render_omaha_response(&[OmahaAppOutcome::UpdateAvailable(dir)], None, now).unwrap();
                assert!(xml.contains("IsDeltaPayload=\"true\""));
                assert!(xml.contains("MetadataSignatureRsa=\"RSASIG_DELTA\""));
                // <package hash_sha256> is hex (update_engine HexStringToBytes);
                // <action sha256> stays Base64.
                assert!(xml.contains("hash_sha256=\"1111\""));
                assert!(xml.contains("fp=\"1.1111\""));
                assert!(!xml.contains("hash_sha256=\"BBBB\""));
                assert!(xml.contains("sha256=\"BBBB\""));
                assert!(xml.contains("OffuttSha512=\"BBBB512\""));
                assert!(xml.contains("OffuttSignatureEd25519=\"EDSIG_DELTA\""));
                assert!(xml.contains("OffuttSignatureMlDsa87=\"PQCSIG_DELTA\""));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // Trimmed equivalent without exact source string falls back to full payload
        // so the device's v2 bound signature verification never fails.
        let req_equiv_delta = OmahaAppRequest {
            version: " 2026.12.04 ".into(),
            ..req_delta.clone()
        };
        match resolve_update(&cat, &req_equiv_delta, &storage, now) {
            OmahaAppOutcome::UpdateAvailable(dir) => {
                assert!(!dir.payload.is_delta, "non-exact delta source must fall back to full");
                assert_eq!(dir.target_version, "2026.12.05.0");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // Below min_allowed_version -> forces full payload instead of retired delta
        let req_old = OmahaAppRequest {
            version: "2026.12.01.0".into(),
            ..req_delta.clone()
        };
        match resolve_update(&cat, &req_old, &storage, now) {
            OmahaAppOutcome::UpdateAvailable(dir) => assert!(!dir.payload.is_delta),
            other => panic!("unexpected outcome: {other:?}"),
        }

        // Already on latest or newer -> noupdate (anti-rollback)
        let req_newer = OmahaAppRequest {
            version: "2026.12.06.0".into(),
            ..req_delta.clone()
        };
        assert!(matches!(
            resolve_update(&cat, &req_newer, &storage, now),
            OmahaAppOutcome::NoUpdate { .. }
        ));

        // Wrong app id -> UnknownApplication
        let req_bad_app = OmahaAppRequest {
            app_id: "{00000000-0000-0000-0000-000000000000}".into(),
            ..req_delta
        };
        assert!(matches!(
            resolve_update(&cat, &req_bad_app, &storage, now),
            OmahaAppOutcome::UnknownApplication { .. }
        ));
    }

    #[test]
    fn renders_omaha_attributes_for_p384_and_pure_pqc_profiles() {
        use chrono::TimeZone;
        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        let make_payload = |ed: Option<&str>, p384: Option<&str>| PayloadArtifact {
            filename: "titaniumos-2026.12.05.0-full.bin".into(),
            size: 1024,
            sha256_b64: "AAAA".into(),
            sha256_hex: "0000".into(),
            sha512_b64: "AAAA512".into(),
            sha512_hex: "0000512".into(),
            metadata_size: 64,
            metadata_signature_rsa: "RSASIG".into(),
            payload_signature_ed25519: ed.map(str::to_string),
            payload_signature_p384: p384.map(str::to_string),
            payload_signature_ml_dsa_87: "PQCSIG".into(),
            is_delta: false,
            source_version: None,
        };

        let p384_fresh = FreshnessAttrs {
            epoch: 9,
            expires_at_unix: 1_800_000_000,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            signature_ed25519: None,
            signature_p384: Some("FR_P384".into()),
            signature_ml_dsa_87: "FR_PQC".into(),
        };
        let p384_dir = UpdateDirective {
            app_id: DEFAULT_APP_ID.into(),
            target_version: "2026.12.05.0".into(),
            codebase_url: "https://offutt.ca/payloads/".into(),
            payload: make_payload(None, Some("P384SIG")),
            max_days_to_scatter: 7,
            deadline: None,
        };
        let p384_xml = render_omaha_response(
            &[OmahaAppOutcome::UpdateAvailable(Box::new(p384_dir))],
            Some(&p384_fresh),
            now,
        )
        .unwrap();
        assert!(p384_xml.contains("OffuttProfile=\"ecdsa-p384+mldsa87\""));
        assert!(p384_xml.contains("OffuttFreshnessP384=\"FR_P384\""));
        assert!(p384_xml.contains("OffuttSignatureP384=\"P384SIG\""));
        assert!(!p384_xml.contains("OffuttFreshnessEd25519"));
        assert!(!p384_xml.contains("OffuttSignatureEd25519"));

        let pure_fresh = FreshnessAttrs {
            epoch: 10,
            expires_at_unix: 1_800_000_000,
            signing_profile: Some(SigningProfile::PureMlDsa87),
            signature_ed25519: None,
            signature_p384: None,
            signature_ml_dsa_87: "FR_PQC".into(),
        };
        let pure_dir = UpdateDirective {
            app_id: DEFAULT_APP_ID.into(),
            target_version: "2026.12.05.0".into(),
            codebase_url: "https://offutt.ca/payloads/".into(),
            payload: make_payload(None, None),
            max_days_to_scatter: 7,
            deadline: None,
        };
        let pure_xml = render_omaha_response(
            &[OmahaAppOutcome::UpdateAvailable(Box::new(pure_dir))],
            Some(&pure_fresh),
            now,
        )
        .unwrap();
        assert!(pure_xml.contains("OffuttProfile=\"mldsa87\""));
        assert!(pure_xml.contains("OffuttFreshnessMlDsa87=\"FR_PQC\""));
        assert!(pure_xml.contains("OffuttSignatureMlDsa87=\"PQCSIG\""));
        assert!(!pure_xml.contains("Ed25519"));
        assert!(!pure_xml.contains("P384"));
    }
}
