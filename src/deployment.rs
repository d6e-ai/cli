use std::fs::File;
use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::cli::{
    DeploymentCreateFields, DeploymentMode, DeploymentProduct, OrganizationDeploymentCommand,
};
use crate::client::{ApiClient, ApiResponse};
use crate::error::CliError;
use crate::organization::{organization_path, validate_uuid};
use crate::output;
use crate::secret_output::PreparedSecretOutput;
use crate::service_key::validate_name;

const MAX_LIST_LIMIT: u32 = 100;
const MAX_PEM_BYTES: usize = 4096;
const MAX_BOTS_TOKEN_FILE_BYTES: usize = 256;
const MAX_SSH_HOST_LEN: usize = 253;
const MAX_PUBLIC_ORIGIN_LEN: usize = 255;
const MAX_SSH_PUBLIC_KEY_LEN: usize = 512;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentSshMetadata {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub public_key: String,
    pub host_key_fingerprint: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentMetadata {
    pub id: String,
    pub organization_id: String,
    pub created_by_user_id: Option<String>,
    pub product: String,
    pub mode: String,
    pub status: String,
    pub name: String,
    pub brand: Option<String>,
    pub public_origin: Option<String>,
    pub ssh: Option<DeploymentSshMetadata>,
    pub provisioned_auth_client_id: Option<String>,
    pub provisioned_host_id: Option<String>,
    pub endpoint_url: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub bootstrap_token_expires_at: Option<String>,
    pub bootstrap_token_consumed_at: Option<String>,
    pub callback_token_expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentsResponse {
    pub deployments: Vec<DeploymentMetadata>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentResponse {
    pub deployment: DeploymentMetadata,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentBootstrapSecret {
    pub report_url: String,
    pub bootstrap_token: SecretString,
    pub callback_token: SecretString,
    pub expires_at: String,
    pub install_command: SecretString,
    pub cloud_init: SecretString,
    #[serde(default)]
    pub enrollment_token_source: Option<String>,
    #[serde(default)]
    pub bots_enrollment_token: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionedAuthClientSecret {
    pub id: String,
    pub client_id: String,
    pub client_secret: SecretString,
    pub redirect_uris: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentSshSetupSecret {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub public_key: String,
    pub authorized_keys_entry: String,
    pub host_key_fingerprint: Option<String>,
    #[serde(default)]
    pub ephemeral_private_key_pem: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDeploymentSecretResponse {
    pub deployment: DeploymentMetadata,
    pub bootstrap: DeploymentBootstrapSecret,
    pub auth_client: Option<ProvisionedAuthClientSecret>,
    pub ssh_setup: Option<DeploymentSshSetupSecret>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshTargetRequest {
    host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
}

struct CreateDeploymentPayload {
    product: &'static str,
    mode: &'static str,
    name: String,
    brand: Option<String>,
    public_origin: Option<String>,
    provision_auth_client: Option<bool>,
    bots_enrollment_token: Option<SecretString>,
    ssh: Option<SshTargetRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateDeploymentRequest<'a> {
    product: &'static str,
    mode: &'static str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_origin: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provision_auth_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bots_enrollment_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh: Option<&'a SshTargetRequest>,
}

impl CreateDeploymentPayload {
    fn as_request(&self) -> CreateDeploymentRequest<'_> {
        CreateDeploymentRequest {
            product: self.product,
            mode: self.mode,
            name: &self.name,
            brand: self.brand.as_deref(),
            public_origin: self.public_origin.as_deref(),
            provision_auth_client: self.provision_auth_client,
            bots_enrollment_token: self
                .bots_enrollment_token
                .as_ref()
                .map(|secret: &SecretString| secret.expose_secret()),
            ssh: self.ssh.as_ref(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DispatchDeploymentRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    ephemeral_private_key_pem: Option<&'a str>,
}

fn deployment_path(
    organization_id: &str,
    deployment_id: Option<&str>,
    suffix: &str,
) -> Result<String, CliError> {
    let mut path: String = organization_path(organization_id, "/deployments")?;
    if let Some(deployment_id) = deployment_id {
        validate_uuid(deployment_id, "deployment_id")?;
        path.push('/');
        path.push_str(deployment_id);
    }
    path.push_str(suffix);
    Ok(path)
}

fn read_bounded_secret(
    mut reader: impl Read,
    max_bytes: usize,
    label: &str,
) -> Result<SecretString, CliError> {
    let limit: u64 = (max_bytes as u64).saturating_add(1);
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    reader.by_ref().take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CliError::InvalidInput {
            message: format!("{label} exceeds maximum size of {max_bytes} bytes"),
        });
    }
    let text: String = String::from_utf8(bytes.to_vec()).map_err(|_| CliError::InvalidInput {
        message: format!("{label} must be valid UTF-8"),
    })?;
    Ok(SecretString::from(text))
}

fn read_secret_source(
    source: &str,
    max_bytes: usize,
    label: &str,
) -> Result<SecretString, CliError> {
    if source == "-" {
        let stdin: std::io::Stdin = std::io::stdin();
        let lock: std::io::StdinLock<'_> = stdin.lock();
        read_bounded_secret(lock, max_bytes, label)
    } else {
        let file: File = File::open(source)?;
        read_bounded_secret(file, max_bytes, label)
    }
}

fn validate_brand(value: &str) -> Result<String, CliError> {
    let bytes: &[u8] = value.as_bytes();
    let valid: bool = !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if !valid {
        return Err(CliError::InvalidInput {
            message: "brand must be a lowercase slug (^[a-z0-9][a-z0-9-]{0,62}$)".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_public_origin(value: &str) -> Result<String, CliError> {
    if value.is_empty() || value != value.trim() || value.len() > MAX_PUBLIC_ORIGIN_LEN {
        return Err(CliError::InvalidInput {
            message: "public_origin must be a canonical bare https:// origin".to_owned(),
        });
    }
    let parsed: Url = Url::parse(value).map_err(|_| CliError::InvalidInput {
        message: "public_origin must be a valid https:// URL".to_owned(),
    })?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || value != parsed.origin().ascii_serialization()
    {
        return Err(CliError::InvalidInput {
            message: "public_origin must be a canonical bare https:// origin without path, query, or trailing slash".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_bots_enrollment_token(raw: &str) -> Result<SecretString, CliError> {
    let trimmed: &str = raw.trim();
    let valid: bool = trimmed.strip_prefix("d6et_").is_some_and(|suffix: &str| {
        (8..=128).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    });
    if !valid {
        return Err(CliError::InvalidInput {
            message: "bots_enrollment_token must start with d6et_ and contain 8 to 128 URL-safe characters".to_owned(),
        });
    }
    Ok(SecretString::from(trimmed.to_owned()))
}

fn validate_ssh_host(value: &str) -> Result<String, CliError> {
    if value.is_empty() || value != value.trim() || value.len() > MAX_SSH_HOST_LEN {
        return Err(CliError::InvalidInput {
            message: "ssh_host must be 1 to 253 non-whitespace characters".to_owned(),
        });
    }
    if !value.bytes().all(|byte: u8| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'-' | b'[' | b']')
    }) {
        return Err(CliError::InvalidInput {
            message: "ssh_host contains invalid characters".to_owned(),
        });
    }
    let candidate: String = if value.contains(':') && !value.starts_with('[') {
        if value.contains('[') || value.contains(']') {
            return Err(CliError::InvalidInput {
                message: "ssh_host has unbalanced brackets".to_owned(),
            });
        }
        format!("[{value}]")
    } else {
        value.to_owned()
    };
    let parsed: Host<String> = Host::parse(&candidate).map_err(|_| CliError::InvalidInput {
        message: "ssh_host must be a valid hostname or IP address".to_owned(),
    })?;
    if matches!(parsed, Host::Domain(ref domain) if domain.contains('[') || domain.contains(']') || domain.contains(':'))
    {
        return Err(CliError::InvalidInput {
            message: "ssh_host must be a valid hostname or IP address".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_ssh_username(value: &str) -> Result<String, CliError> {
    let bytes: &[u8] = value.as_bytes();
    let valid: bool = !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes.iter().all(|byte: &u8| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
        });
    if !valid {
        return Err(CliError::InvalidInput {
            message: "ssh_username must match ^[a-z_][a-z0-9_-]{0,31}$".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_ssh_fingerprint(value: &str) -> Result<String, CliError> {
    let valid: bool = value.strip_prefix("SHA256:").is_some_and(|body: &str| {
        let trimmed: &str = body.strip_suffix('=').unwrap_or(body);
        trimmed.len() == 43
            && trimmed
                .bytes()
                .all(|byte: u8| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
    });
    if !valid {
        return Err(CliError::InvalidInput {
            message: "ssh_host_key_fingerprint must be a SHA256:... fingerprint".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_ssh_public_key(value: &str) -> Result<String, CliError> {
    if value.is_empty()
        || value.len() > MAX_SSH_PUBLIC_KEY_LEN
        || value.bytes().any(|byte: u8| byte < 0x20 || byte == 0x7f)
    {
        return Err(CliError::InvalidInput {
            message: "ssh_public_key must be a valid OpenSSH ssh-ed25519 public key".to_owned(),
        });
    }
    let parts: Vec<&str> = value.split(' ').collect();
    if !(parts.len() == 2 || parts.len() == 3) || parts[0] != "ssh-ed25519" {
        return Err(CliError::InvalidInput {
            message: "ssh_public_key must use the OpenSSH ssh-ed25519 format".to_owned(),
        });
    }
    if let Some(comment) = parts.get(2) {
        let valid_comment: bool = (1..=128).contains(&comment.len())
            && comment.bytes().all(|byte: u8| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b':' | b'-')
            });
        if !valid_comment {
            return Err(CliError::InvalidInput {
                message: "ssh_public_key comment contains invalid characters".to_owned(),
            });
        }
    }
    let blob: Vec<u8> = STANDARD
        .decode(parts[1])
        .map_err(|_| CliError::InvalidInput {
            message: "ssh_public_key must contain valid base64 key material".to_owned(),
        })?;
    // Wire format: uint32(11) + "ssh-ed25519" (11B) + uint32(32) + key (32B) = 51B
    let valid_wire: bool = blob.len() == 51
        && blob[0..4] == [0_u8, 0_u8, 0_u8, 11_u8]
        && &blob[4..15] == b"ssh-ed25519"
        && blob[15..19] == [0_u8, 0_u8, 0_u8, 32_u8];
    if !valid_wire {
        return Err(CliError::InvalidInput {
            message: "ssh_public_key must be a valid OpenSSH ssh-ed25519 key".to_owned(),
        });
    }
    Ok(value.to_owned())
}

fn validate_ephemeral_pem(raw: SecretString) -> Result<SecretString, CliError> {
    let value: &str = raw.expose_secret();
    if value.is_empty()
        || value.len() > MAX_PEM_BYTES
        || !value.contains("-----BEGIN PRIVATE KEY-----")
        || !value.contains("-----END PRIVATE KEY-----")
    {
        return Err(CliError::InvalidInput {
            message: "ephemeral private key must be a PKCS#8 PEM private key (at most 4096 bytes)"
                .to_owned(),
        });
    }
    Ok(raw)
}

fn build_create_payload(
    fields: &DeploymentCreateFields,
) -> Result<CreateDeploymentPayload, CliError> {
    let name: String = validate_name(&fields.name)?.to_owned();
    let brand: Option<String> = match fields.brand.as_deref() {
        Some(value) => Some(validate_brand(value)?),
        None => None,
    };

    let has_any_ssh: bool = fields.ssh_host.is_some()
        || fields.ssh_port.is_some()
        || fields.ssh_username.is_some()
        || fields.ssh_host_key_fingerprint.is_some()
        || fields.ssh_public_key.is_some();

    let ssh: Option<SshTargetRequest> = match fields.mode {
        DeploymentMode::Bootstrap => {
            if has_any_ssh {
                return Err(CliError::InvalidInput {
                    message: "SSH target options are only allowed when --mode ssh is set"
                        .to_owned(),
                });
            }
            None
        }
        DeploymentMode::Ssh => {
            let host_raw: &str =
                fields
                    .ssh_host
                    .as_deref()
                    .ok_or_else(|| CliError::InvalidInput {
                        message: "--ssh-host is required when --mode ssh is set".to_owned(),
                    })?;
            let username_raw: &str =
                fields
                    .ssh_username
                    .as_deref()
                    .ok_or_else(|| CliError::InvalidInput {
                        message: "--ssh-username is required when --mode ssh is set".to_owned(),
                    })?;
            if fields.ssh_port == Some(0) {
                return Err(CliError::InvalidInput {
                    message: "ssh_port must be between 1 and 65535".to_owned(),
                });
            }
            let host: String = validate_ssh_host(host_raw)?;
            let username: String = validate_ssh_username(username_raw)?;
            let host_key_fingerprint: Option<String> =
                match fields.ssh_host_key_fingerprint.as_deref() {
                    Some(value) => Some(validate_ssh_fingerprint(value)?),
                    None => None,
                };
            let public_key: Option<String> = match fields.ssh_public_key.as_deref() {
                Some(value) => Some(validate_ssh_public_key(value)?),
                None => None,
            };
            Some(SshTargetRequest {
                host,
                port: fields.ssh_port,
                username,
                host_key_fingerprint,
                public_key,
            })
        }
    };

    let public_origin: Option<String> = match (fields.product, fields.public_origin.as_deref()) {
        (DeploymentProduct::Bots, Some(_)) => {
            return Err(CliError::InvalidInput {
                message: "--public-origin is not allowed for bots deployments".to_owned(),
            });
        }
        (_, Some(value)) => Some(validate_public_origin(value)?),
        (_, None) => None,
    };

    if fields.product == DeploymentProduct::Bots && fields.provision_auth_client == Some(true) {
        return Err(CliError::InvalidInput {
            message: "--provision-auth-client true is not supported for bots deployments"
                .to_owned(),
        });
    }

    let bots_enrollment_token: Option<SecretString> =
        match (fields.product, fields.bots_enrollment_token_file.as_deref()) {
            (DeploymentProduct::Bots, Some(source)) => {
                let raw_token: SecretString =
                    read_secret_source(source, MAX_BOTS_TOKEN_FILE_BYTES, "bots_enrollment_token")?;
                Some(validate_bots_enrollment_token(raw_token.expose_secret())?)
            }
            (_, Some(_)) => {
                return Err(CliError::InvalidInput {
                    message:
                        "--bots-enrollment-token-file is only allowed when --product bots is set"
                            .to_owned(),
                });
            }
            (_, None) => None,
        };

    Ok(CreateDeploymentPayload {
        product: fields.product.as_str(),
        mode: fields.mode.as_str(),
        name,
        brand,
        public_origin,
        provision_auth_client: fields.provision_auth_client,
        bots_enrollment_token,
        ssh,
    })
}

pub async fn run(
    client: &ApiClient,
    command: OrganizationDeploymentCommand,
) -> Result<(), CliError> {
    match command {
        OrganizationDeploymentCommand::List {
            organization_id,
            limit,
        } => {
            let suffix: String = match limit {
                Some(value) if (1..=MAX_LIST_LIMIT).contains(&value) => {
                    format!("?limit={value}")
                }
                Some(_) => {
                    return Err(CliError::InvalidInput {
                        message: format!("limit must be between 1 and {MAX_LIST_LIMIT}"),
                    });
                }
                None => String::new(),
            };
            let path: String = deployment_path(&organization_id, None, &suffix)?;
            let response: ApiResponse<DeploymentsResponse> = client.get(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        OrganizationDeploymentCommand::Show {
            organization_id,
            deployment_id,
        } => {
            let path: String = deployment_path(&organization_id, Some(&deployment_id), "")?;
            let response: ApiResponse<DeploymentResponse> = client.get(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        OrganizationDeploymentCommand::Create {
            organization_id,
            fields,
        } => {
            let path: String = deployment_path(&organization_id, None, "")?;
            let payload: CreateDeploymentPayload = build_create_payload(&fields)?;
            let sink: PreparedSecretOutput = PreparedSecretOutput::prepare(&fields.secret_output)?;
            let body: CreateDeploymentRequest<'_> = payload.as_request();
            let raw: ApiResponse<Zeroizing<Vec<u8>>> = client.post_raw(&path, &body).await?;
            let (sink, parsed): (PreparedSecretOutput, CreateDeploymentSecretResponse) =
                sink.decode_secret_response(&raw.value)?;
            sink.emit_deployment(&parsed, raw.request_id.as_deref())
        }
        OrganizationDeploymentCommand::Cancel {
            organization_id,
            deployment_id,
        } => {
            let path: String = deployment_path(&organization_id, Some(&deployment_id), "")?;
            let response: ApiResponse<DeploymentResponse> = client.delete(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        OrganizationDeploymentCommand::Dispatch {
            organization_id,
            deployment_id,
            ephemeral_private_key_file,
        } => {
            let path: String =
                deployment_path(&organization_id, Some(&deployment_id), "/dispatch")?;
            let key_pem: Option<SecretString> = match ephemeral_private_key_file.as_deref() {
                Some(source) => Some(validate_ephemeral_pem(read_secret_source(
                    source,
                    MAX_PEM_BYTES,
                    "ephemeral_private_key_pem",
                )?)?),
                None => None,
            };
            let body: DispatchDeploymentRequest<'_> = DispatchDeploymentRequest {
                ephemeral_private_key_pem: key_pem
                    .as_ref()
                    .map(|secret: &SecretString| secret.expose_secret()),
            };
            let response: ApiResponse<DeploymentResponse> = client.post(&path, &body).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::net::SocketAddr;

    use clap::Parser;
    #[cfg(unix)]
    use secrecy::SecretString;
    use serde_json::Value;
    #[cfg(unix)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(unix)]
    use tokio::net::{TcpListener, TcpStream};
    #[cfg(unix)]
    use url::Url;

    #[cfg(unix)]
    use super::run;
    use super::{
        DeploymentResponse, build_create_payload, deployment_path, read_bounded_secret,
        validate_brand, validate_ephemeral_pem, validate_public_origin, validate_ssh_host,
        validate_ssh_public_key,
    };
    #[cfg(unix)]
    use crate::cli::OrganizationDeploymentCommand;
    use crate::cli::{Cli, DeploymentCreateFields, DeploymentMode, DeploymentProduct};
    #[cfg(unix)]
    use crate::client::ApiClient;

    const ORG_ID: &str = "f58b3dc3-323a-4546-b3ca-567f43b7a032";
    const DEPLOYMENT_ID: &str = "01941234-5678-7abc-8def-0123456789ab";
    const DEPLOYMENT_BODY: &str = r#"{"id":"01941234-5678-7abc-8def-0123456789ab","organizationId":"f58b3dc3-323a-4546-b3ca-567f43b7a032","createdByUserId":"99999999-8888-4777-8666-555555555555","product":"d6e","mode":"ssh","status":"awaiting_host","name":"Primary","brand":"acme","publicOrigin":"https://app.example.com","ssh":{"host":"203.0.113.10","port":22,"username":"deploy","publicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData","hostKeyFingerprint":null},"provisionedAuthClientId":"5c7a1ad6-fd92-4c48-b37d-7e62d504c96f","provisionedHostId":null,"endpointUrl":null,"errorCode":null,"errorMessage":null,"bootstrapTokenExpiresAt":"2026-12-13T01:00:00.000Z","bootstrapTokenConsumedAt":null,"callbackTokenExpiresAt":"2026-12-13T02:00:00.000Z","createdAt":"2026-12-13T00:00:00.000Z","updatedAt":"2026-12-13T00:00:00.000Z","startedAt":null,"finishedAt":null}"#;

    #[cfg(unix)]
    async fn test_client() -> (TcpListener, ApiClient) {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("API listener");
        let address: SocketAddr = listener.local_addr().expect("API address");
        let url: Url = Url::parse(&format!("http://{address}/")).expect("API URL");
        let client: ApiClient =
            ApiClient::new(url, SecretString::from("access-only".to_owned())).expect("API client");
        (listener, client)
    }

    #[cfg(unix)]
    async fn read_request(stream: &mut TcpStream) -> String {
        let mut bytes: Vec<u8> = Vec::new();
        let mut chunk: [u8; 1024] = [0_u8; 1024];
        loop {
            let count: usize = stream.read(&mut chunk).await.expect("read request");
            assert!(count > 0, "request ended early");
            bytes.extend_from_slice(&chunk[..count]);
            let Some(headers_end) = bytes
                .windows(4)
                .position(|window: &[u8]| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers: String = String::from_utf8_lossy(&bytes[..headers_end]).into_owned();
            let content_length: usize = headers
                .lines()
                .find_map(|line: &str| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|length: &str| length.parse::<usize>().ok())
                })
                .unwrap_or(0);
            if bytes.len() >= headers_end + 4 + content_length {
                return String::from_utf8(bytes).expect("UTF-8 request");
            }
        }
    }

    #[cfg(unix)]
    async fn send_response(stream: &mut TcpStream, status: &str, body: &str) {
        let response: String = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: req-dep\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("send response");
    }

    fn base_create_fields() -> DeploymentCreateFields {
        DeploymentCreateFields {
            product: DeploymentProduct::D6e,
            mode: DeploymentMode::Bootstrap,
            name: "Primary".to_owned(),
            brand: None,
            public_origin: None,
            provision_auth_client: None,
            bots_enrollment_token_file: None,
            ssh_host: None,
            ssh_port: None,
            ssh_username: None,
            ssh_host_key_fingerprint: None,
            ssh_public_key: None,
            secret_output: "-".to_owned(),
        }
    }

    #[test]
    fn deployment_paths_reject_path_injection() {
        assert_eq!(
            deployment_path(ORG_ID, Some(DEPLOYMENT_ID), "/dispatch").expect("dispatch path"),
            format!("api/v1/organizations/{ORG_ID}/deployments/{DEPLOYMENT_ID}/dispatch")
        );
        assert!(deployment_path(ORG_ID, Some("../other"), "").is_err());
        assert!(deployment_path("../me", None, "").is_err());
    }

    #[test]
    fn deployment_create_requires_secret_output_and_validates_combinations() {
        assert!(
            Cli::try_parse_from([
                "d6e",
                "organization",
                "deployment",
                "create",
                ORG_ID,
                "--product",
                "d6e",
                "--name",
                "Primary"
            ])
            .is_err(),
            "--secret-output must be required"
        );

        let mut bots_with_origin: DeploymentCreateFields = base_create_fields();
        bots_with_origin.product = DeploymentProduct::Bots;
        bots_with_origin.public_origin = Some("https://app.example.com".to_owned());
        assert!(build_create_payload(&bots_with_origin).is_err());

        let mut bots_with_auth_client: DeploymentCreateFields = base_create_fields();
        bots_with_auth_client.product = DeploymentProduct::Bots;
        bots_with_auth_client.provision_auth_client = Some(true);
        assert!(build_create_payload(&bots_with_auth_client).is_err());

        let mut d6e_with_bots_token: DeploymentCreateFields = base_create_fields();
        d6e_with_bots_token.bots_enrollment_token_file = Some("./token.txt".to_owned());
        assert!(build_create_payload(&d6e_with_bots_token).is_err());

        let mut bootstrap_with_ssh: DeploymentCreateFields = base_create_fields();
        bootstrap_with_ssh.ssh_host = Some("203.0.113.10".to_owned());
        assert!(build_create_payload(&bootstrap_with_ssh).is_err());

        let mut ssh_without_host: DeploymentCreateFields = base_create_fields();
        ssh_without_host.mode = DeploymentMode::Ssh;
        ssh_without_host.ssh_username = Some("deploy".to_owned());
        assert!(build_create_payload(&ssh_without_host).is_err());

        assert!(validate_brand("acme-prod").is_ok());
        assert!(validate_brand("Bad_Brand").is_err());
        assert!(validate_public_origin("https://app.example.com").is_ok());
        assert!(validate_public_origin("https://app.example.com/").is_err());
        assert!(validate_public_origin("http://app.example.com").is_err());
        assert!(validate_ssh_host("203.0.113.10").is_ok());
        assert!(validate_ssh_host("node.example.com").is_ok());
        assert!(validate_ssh_host("2001:db8::1").is_ok());
        assert!(validate_ssh_host("[2001:db8::1]").is_ok());
        assert!(validate_ssh_host("a]b[").is_err());
        assert!(validate_ssh_host("[2001:db8::1").is_err());

        let valid_ed25519_key: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA deploy@host";
        assert!(validate_ssh_public_key(valid_ed25519_key).is_ok());
        assert!(
            validate_ssh_public_key(&format!(
                "{valid_ed25519_key}\ncommand=\"id\" ssh-ed25519 AAA"
            ))
            .is_err(),
            "embedded newline must be rejected"
        );
        assert!(validate_ssh_public_key("ssh-ed25519 not-valid-wire").is_err());

        let oversized: Vec<u8> = vec![b'a'; 17];
        assert!(read_bounded_secret(oversized.as_slice(), 16, "secret").is_err());
        assert!(read_bounded_secret(&oversized[..16], 16, "secret").is_ok());

        assert!(
            validate_ephemeral_pem(secrecy::SecretString::from(
                "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n".to_owned()
            ))
            .is_ok()
        );
        assert!(
            validate_ephemeral_pem(secrecy::SecretString::from("not-a-pem".to_owned())).is_err()
        );
    }

    #[test]
    fn metadata_response_cannot_serialize_deployment_secrets() {
        let body: String = format!(
            "{{\"deployment\":{DEPLOYMENT_BODY},\"bootstrap\":{{\"bootstrapToken\":\"d6ed_secret\",\"callbackToken\":\"d6er_secret\"}},\"authClient\":{{\"clientSecret\":\"d6es_secret\"}},\"sshSetup\":{{\"ephemeralPrivateKeyPem\":\"pem-secret\"}}}}"
        );
        let response: DeploymentResponse = serde_json::from_str(&body).expect("metadata response");
        let output: String = serde_json::to_string(&response).expect("metadata JSON");
        assert!(!output.contains("d6ed_secret"));
        assert!(!output.contains("d6er_secret"));
        assert!(!output.contains("d6es_secret"));
        assert!(!output.contains("pem-secret"));
        assert!(!output.contains("\"bootstrap\""));
        assert!(!output.contains("\"bootstrapToken\""));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn existing_secret_file_blocks_deployment_create_before_post() {
        use std::fs;
        use std::time::Duration;

        use tempfile::tempdir;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("dep-secret.json");
        fs::write(&path, "keep").expect("existing file");
        let (listener, client): (TcpListener, ApiClient) = test_client().await;
        let mut fields: DeploymentCreateFields = base_create_fields();
        fields.secret_output = path.to_str().expect("UTF-8 path").to_owned();

        let result: Result<(), crate::error::CliError> = run(
            &client,
            OrganizationDeploymentCommand::Create {
                organization_id: ORG_ID.to_owned(),
                fields: Box::new(fields),
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).expect("file content"), "keep");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "create request must not be sent"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn all_deployment_operations_follow_contract_and_save_one_time_secrets() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        use tempfile::tempdir;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let secret_path: std::path::PathBuf = directory.path().join("deployment-secret.json");
        let pem_path: std::path::PathBuf = directory.path().join("ephemeral.pem");
        let pem_content: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFakeKeyMaterial\n-----END PRIVATE KEY-----\n";
        fs::write(&pem_path, pem_content).expect("pem fixture");

        let secret_path_for_server: std::path::PathBuf = secret_path.clone();
        let (listener, client): (TcpListener, ApiClient) = test_client().await;

        let server: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let base: String = format!("/api/v1/organizations/{ORG_ID}/deployments");
            for step in 0..5 {
                let (mut stream, _): (TcpStream, SocketAddr) =
                    listener.accept().await.expect("deployment request");
                let request: String = read_request(&mut stream).await;
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer access-only")
                );
                let request_line: &str = request.lines().next().expect("request line");
                let body: &str = request.split("\r\n\r\n").nth(1).unwrap_or("");
                let (expected_line, expected_body, response_body, status): (
                    String,
                    Option<Value>,
                    String,
                    &str,
                ) = match step {
                    0 => (
                        format!("GET {base}?limit=10 HTTP/1.1"),
                        None,
                        format!("{{\"deployments\":[{DEPLOYMENT_BODY}]}}"),
                        "200 OK",
                    ),
                    1 => (
                        format!("GET {base}/{DEPLOYMENT_ID} HTTP/1.1"),
                        None,
                        format!("{{\"deployment\":{DEPLOYMENT_BODY}}}"),
                        "200 OK",
                    ),
                    2 => {
                        assert!(
                            secret_path_for_server.exists(),
                            "secret sink must be prepared before POST"
                        );
                        let mode: u32 = fs::metadata(&secret_path_for_server)
                            .expect("reserved file")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o600);
                        (
                            format!("POST {base} HTTP/1.1"),
                            Some(serde_json::json!({
                                "product": "d6e",
                                "mode": "ssh",
                                "name": "Primary",
                                "brand": "acme",
                                "publicOrigin": "https://app.example.com",
                                "provisionAuthClient": true,
                                "ssh": {
                                    "host": "203.0.113.10",
                                    "port": 2222,
                                    "username": "deploy"
                                }
                            })),
                            format!(
                                "{{\"deployment\":{DEPLOYMENT_BODY},\"bootstrap\":{{\"reportUrl\":\"https://www.d6e.ai/api/v1/deployments/{DEPLOYMENT_ID}/report\",\"bootstrapToken\":\"d6ed_fake_bootstrap\",\"callbackToken\":\"d6er_fake_callback\",\"expiresAt\":\"2026-12-13T01:00:00.000Z\",\"installCommand\":\"sh -eu -c 'echo fake'\",\"cloudInit\":\"#cloud-config\\n\"}},\"authClient\":{{\"id\":\"5c7a1ad6-fd92-4c48-b37d-7e62d504c96f\",\"clientId\":\"d6e_0123456789abcdef0123456789abcdef\",\"clientSecret\":\"d6es_fake_client_secret\",\"redirectUris\":[\"https://app.example.com/auth/callback\"]}},\"sshSetup\":{{\"host\":\"203.0.113.10\",\"port\":2222,\"username\":\"deploy\",\"publicKey\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData\",\"authorizedKeysEntry\":\"no-port-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData\",\"hostKeyFingerprint\":null,\"ephemeralPrivateKeyPem\":\"-----BEGIN PRIVATE KEY-----\\nFAKE\\n-----END PRIVATE KEY-----\\n\"}}}}"
                            ),
                            "201 Created",
                        )
                    }
                    3 => (
                        format!("POST {base}/{DEPLOYMENT_ID}/dispatch HTTP/1.1"),
                        Some(serde_json::json!({
                            "ephemeralPrivateKeyPem": pem_content
                        })),
                        format!("{{\"deployment\":{DEPLOYMENT_BODY}}}"),
                        "202 Accepted",
                    ),
                    4 => (
                        format!("DELETE {base}/{DEPLOYMENT_ID} HTTP/1.1"),
                        None,
                        format!("{{\"deployment\":{DEPLOYMENT_BODY}}}"),
                        "200 OK",
                    ),
                    _ => unreachable!(),
                };
                assert_eq!(request_line, expected_line);
                if let Some(expected_body) = expected_body {
                    let actual: Value = serde_json::from_str(body).expect("request JSON");
                    assert_eq!(actual, expected_body);
                } else {
                    assert!(body.is_empty());
                }
                send_response(&mut stream, status, &response_body).await;
            }
        });

        run(
            &client,
            OrganizationDeploymentCommand::List {
                organization_id: ORG_ID.to_owned(),
                limit: Some(10),
            },
        )
        .await
        .expect("list");
        run(
            &client,
            OrganizationDeploymentCommand::Show {
                organization_id: ORG_ID.to_owned(),
                deployment_id: DEPLOYMENT_ID.to_owned(),
            },
        )
        .await
        .expect("show");

        let mut create_fields: DeploymentCreateFields = base_create_fields();
        create_fields.mode = DeploymentMode::Ssh;
        create_fields.brand = Some("acme".to_owned());
        create_fields.public_origin = Some("https://app.example.com".to_owned());
        create_fields.provision_auth_client = Some(true);
        create_fields.ssh_host = Some("203.0.113.10".to_owned());
        create_fields.ssh_port = Some(2222);
        create_fields.ssh_username = Some("deploy".to_owned());
        create_fields.secret_output = secret_path.to_str().expect("UTF-8 path").to_owned();
        run(
            &client,
            OrganizationDeploymentCommand::Create {
                organization_id: ORG_ID.to_owned(),
                fields: Box::new(create_fields),
            },
        )
        .await
        .expect("create");

        run(
            &client,
            OrganizationDeploymentCommand::Dispatch {
                organization_id: ORG_ID.to_owned(),
                deployment_id: DEPLOYMENT_ID.to_owned(),
                ephemeral_private_key_file: Some(pem_path.to_str().expect("UTF-8 path").to_owned()),
            },
        )
        .await
        .expect("dispatch");
        run(
            &client,
            OrganizationDeploymentCommand::Cancel {
                organization_id: ORG_ID.to_owned(),
                deployment_id: DEPLOYMENT_ID.to_owned(),
            },
        )
        .await
        .expect("cancel");

        server.await.expect("mock API");

        let secret_doc: Value =
            serde_json::from_slice(&fs::read(&secret_path).expect("deployment secret file"))
                .expect("secret JSON");
        assert_eq!(secret_doc["deploymentId"], DEPLOYMENT_ID);
        assert_eq!(
            secret_doc["bootstrap"]["bootstrapToken"],
            "d6ed_fake_bootstrap"
        );
        assert_eq!(
            secret_doc["bootstrap"]["callbackToken"],
            "d6er_fake_callback"
        );
        assert_eq!(
            secret_doc["authClient"]["clientSecret"],
            "d6es_fake_client_secret"
        );
        assert_eq!(
            secret_doc["sshSetup"]["ephemeralPrivateKeyPem"],
            "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n"
        );
    }
}
