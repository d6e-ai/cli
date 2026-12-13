use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::{
    FranchiseServiceKeyCommand, OrganizationServiceKeyCommand, ServiceKeyCreateFields,
    ServiceKeyScope,
};
use crate::client::{ApiClient, ApiResponse};
use crate::error::CliError;
use crate::franchise::franchise_path;
use crate::organization::{organization_path, validate_uuid};
use crate::output;
use crate::secret_output::PreparedSecretOutput;

const MAX_NAME_UTF16_LEN: usize = 100;
const MIN_EXPIRES_IN_DAYS: u32 = 1;
const MAX_EXPIRES_IN_DAYS: u32 = 3650;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceKeyMetadata {
    pub id: String,
    pub scope_type: String,
    pub organization_id: Option<String>,
    pub franchise_id: Option<String>,
    pub acting_user_id: String,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_by_user_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceKeysResponse {
    pub service_keys: Vec<ServiceKeyMetadata>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceKeyResponse {
    pub service_key: ServiceKeyMetadata,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceKeySecretResponse {
    pub service_key: ServiceKeyMetadata,
    pub api_key: SecretString,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateServiceKeyRequest<'a> {
    name: &'a str,
    scopes: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_days: Option<u32>,
}

pub(crate) fn validate_name(value: &str) -> Result<&str, CliError> {
    let trimmed: &str = value.trim();
    if trimmed.is_empty() || trimmed.encode_utf16().count() > MAX_NAME_UTF16_LEN {
        return Err(CliError::InvalidInput {
            message: format!("name must contain 1 to {MAX_NAME_UTF16_LEN} characters"),
        });
    }
    if trimmed.chars().any(|ch: char| {
        ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return Err(CliError::InvalidInput {
            message: "name must not contain control characters".to_owned(),
        });
    }
    Ok(trimmed)
}

fn deduplicate_scopes(scopes: &[ServiceKeyScope]) -> Result<Vec<&'static str>, CliError> {
    let mut values: Vec<&'static str> = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let name: &'static str = scope.as_str();
        if !values.contains(&name) {
            values.push(name);
        }
    }
    if values.is_empty() {
        return Err(CliError::InvalidInput {
            message: "at least one --scope is required".to_owned(),
        });
    }
    Ok(values)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(|byte: &u8| byte.is_ascii_digit()) {
        return None;
    }
    let text: &str = std::str::from_utf8(bytes).ok()?;
    text.parse::<u32>().ok()
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let is_leap: bool =
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    }
}

fn validate_iso_datetime(value: &str) -> Result<&str, CliError> {
    let trimmed: &str = value.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    // Minimum length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(CliError::InvalidInput {
            message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
        });
    }
    let year: u32 = parse_ascii_digits(&bytes[0..4]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;
    let month: u32 = parse_ascii_digits(&bytes[5..7]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;
    let day: u32 = parse_ascii_digits(&bytes[8..10]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;
    let hour: u32 = parse_ascii_digits(&bytes[11..13]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;
    let minute: u32 = parse_ascii_digits(&bytes[14..16]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;
    let second: u32 = parse_ascii_digits(&bytes[17..19]).ok_or_else(|| CliError::InvalidInput {
        message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
    })?;

    let max_day: u32 = days_in_month(year, month);
    if year == 0
        || max_day == 0
        || !(1..=max_day).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(CliError::InvalidInput {
            message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
        });
    }

    let mut rest: &[u8] = &bytes[19..];
    if rest.first() == Some(&b'.') {
        rest = &rest[1..];
        let frac_len: usize = rest
            .iter()
            .take_while(|byte: &&u8| byte.is_ascii_digit())
            .count();
        if frac_len == 0 {
            return Err(CliError::InvalidInput {
                message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
            });
        }
        rest = &rest[frac_len..];
    }

    let valid_tz: bool = match rest {
        [b'Z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            let tz_hour: Option<u32> = parse_ascii_digits(&[*h1, *h2]);
            let tz_min: Option<u32> = parse_ascii_digits(&[*m1, *m2]);
            matches!((tz_hour, tz_min), (Some(h), Some(m)) if h <= 23 && m <= 59)
        }
        _ => false,
    };
    if !valid_tz {
        return Err(CliError::InvalidInput {
            message: "expires_at must be a valid ISO-8601 datetime with timezone".to_owned(),
        });
    }
    Ok(trimmed)
}

fn build_create_request<'a>(
    fields: &'a ServiceKeyCreateFields,
) -> Result<CreateServiceKeyRequest<'a>, CliError> {
    if fields.expires_at.is_some() && fields.expires_in_days.is_some() {
        return Err(CliError::InvalidInput {
            message: "specify at most one of --expires-at or --expires-in-days".to_owned(),
        });
    }
    let name: &'a str = validate_name(&fields.name)?;
    let scopes: Vec<&'static str> = deduplicate_scopes(&fields.scopes)?;
    let expires_at: Option<&'a str> = match fields.expires_at.as_deref() {
        Some(raw) => Some(validate_iso_datetime(raw)?),
        None => None,
    };
    if let Some(days) = fields.expires_in_days
        && !(MIN_EXPIRES_IN_DAYS..=MAX_EXPIRES_IN_DAYS).contains(&days)
    {
        return Err(CliError::InvalidInput {
            message: format!(
                "expires_in_days must be between {MIN_EXPIRES_IN_DAYS} and {MAX_EXPIRES_IN_DAYS}"
            ),
        });
    }
    Ok(CreateServiceKeyRequest {
        name,
        scopes,
        expires_at,
        expires_in_days: fields.expires_in_days,
    })
}

fn organization_service_key_path(
    organization_id: &str,
    key_id: Option<&str>,
) -> Result<String, CliError> {
    let mut path: String = organization_path(organization_id, "/service-keys")?;
    if let Some(key_id) = key_id {
        validate_uuid(key_id, "key_id")?;
        path.push('/');
        path.push_str(key_id);
    }
    Ok(path)
}

fn franchise_service_key_path(
    franchise_id: &str,
    key_id: Option<&str>,
) -> Result<String, CliError> {
    let mut path: String = franchise_path(franchise_id, "/service-keys")?;
    if let Some(key_id) = key_id {
        validate_uuid(key_id, "key_id")?;
        path.push('/');
        path.push_str(key_id);
    }
    Ok(path)
}

async fn list_keys(client: &ApiClient, path: &str) -> Result<(), CliError> {
    let response: ApiResponse<ServiceKeysResponse> = client.get(path).await?;
    output::print_data(&response.value, response.request_id.as_deref())
}

async fn create_key(
    client: &ApiClient,
    path: &str,
    fields: &ServiceKeyCreateFields,
) -> Result<(), CliError> {
    let body: CreateServiceKeyRequest<'_> = build_create_request(fields)?;
    let sink: PreparedSecretOutput = PreparedSecretOutput::prepare(&fields.secret_output)?;
    let raw: ApiResponse<Zeroizing<Vec<u8>>> = client.post_raw(path, &body).await?;
    let (sink, parsed): (PreparedSecretOutput, ServiceKeySecretResponse) =
        sink.decode_secret_response(&raw.value)?;
    sink.emit_service_key(&parsed, raw.request_id.as_deref())
}

async fn revoke_key(client: &ApiClient, path: &str) -> Result<(), CliError> {
    let response: ApiResponse<ServiceKeyResponse> = client.delete(path).await?;
    output::print_data(&response.value, response.request_id.as_deref())
}

pub async fn run_organization(
    client: &ApiClient,
    command: OrganizationServiceKeyCommand,
) -> Result<(), CliError> {
    match command {
        OrganizationServiceKeyCommand::List { organization_id } => {
            let path: String = organization_service_key_path(&organization_id, None)?;
            list_keys(client, &path).await
        }
        OrganizationServiceKeyCommand::Create {
            organization_id,
            fields,
        } => {
            let path: String = organization_service_key_path(&organization_id, None)?;
            create_key(client, &path, &fields).await
        }
        OrganizationServiceKeyCommand::Revoke {
            organization_id,
            key_id,
        } => {
            let path: String = organization_service_key_path(&organization_id, Some(&key_id))?;
            revoke_key(client, &path).await
        }
    }
}

pub async fn run_franchise(
    client: &ApiClient,
    command: FranchiseServiceKeyCommand,
) -> Result<(), CliError> {
    match command {
        FranchiseServiceKeyCommand::List { franchise_id } => {
            let path: String = franchise_service_key_path(&franchise_id, None)?;
            list_keys(client, &path).await
        }
        FranchiseServiceKeyCommand::Create {
            franchise_id,
            fields,
        } => {
            let path: String = franchise_service_key_path(&franchise_id, None)?;
            create_key(client, &path, &fields).await
        }
        FranchiseServiceKeyCommand::Revoke {
            franchise_id,
            key_id,
        } => {
            let path: String = franchise_service_key_path(&franchise_id, Some(&key_id))?;
            revoke_key(client, &path).await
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

    use super::{
        ServiceKeyResponse, build_create_request, franchise_service_key_path,
        organization_service_key_path, validate_iso_datetime, validate_name,
    };
    #[cfg(unix)]
    use super::{run_franchise, run_organization};
    use crate::cli::{Cli, ServiceKeyCreateFields, ServiceKeyScope};
    #[cfg(unix)]
    use crate::cli::{FranchiseServiceKeyCommand, OrganizationServiceKeyCommand};
    #[cfg(unix)]
    use crate::client::ApiClient;

    const ORG_ID: &str = "f58b3dc3-323a-4546-b3ca-567f43b7a032";
    const FRANCHISE_ID: &str = "11111111-2222-4333-8444-555555555555";
    const KEY_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const FRANCHISE_KEY_BODY: &str = r#"{"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","scopeType":"franchise","organizationId":null,"franchiseId":"11111111-2222-4333-8444-555555555555","actingUserId":"99999999-8888-4777-8666-555555555555","name":"1SBC Control Plane","keyPrefix":"d6em_12345678","scopes":["organizations:write","deployments:write"],"status":"active","expiresAt":"2027-01-01T00:00:00.000Z","lastUsedAt":null,"revokedAt":null,"createdByUserId":"99999999-8888-4777-8666-555555555555","createdAt":"2026-12-13T00:00:00.000Z","updatedAt":"2026-12-13T00:00:00.000Z"}"#;
    const ORG_KEY_BODY: &str = r#"{"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","scopeType":"organization","organizationId":"f58b3dc3-323a-4546-b3ca-567f43b7a032","franchiseId":null,"actingUserId":"99999999-8888-4777-8666-555555555555","name":"Org CI","keyPrefix":"d6em_abcdef12","scopes":["deployments:read"],"status":"active","expiresAt":null,"lastUsedAt":null,"revokedAt":null,"createdByUserId":"99999999-8888-4777-8666-555555555555","createdAt":"2026-12-13T00:00:00.000Z","updatedAt":"2026-12-13T00:00:00.000Z"}"#;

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
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: req-sk\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("send response");
    }

    #[test]
    fn service_key_paths_reject_non_uuid_and_path_injection() {
        assert_eq!(
            franchise_service_key_path(FRANCHISE_ID, Some(KEY_ID)).expect("franchise key path"),
            format!("api/v1/franchise/{FRANCHISE_ID}/service-keys/{KEY_ID}")
        );
        assert_eq!(
            organization_service_key_path(ORG_ID, Some(KEY_ID)).expect("org key path"),
            format!("api/v1/organizations/{ORG_ID}/service-keys/{KEY_ID}")
        );
        assert!(franchise_service_key_path("../me", None).is_err());
        assert!(franchise_service_key_path(FRANCHISE_ID, Some("../other")).is_err());
        assert!(organization_service_key_path(ORG_ID, Some("not-a-uuid")).is_err());
    }

    #[test]
    fn cli_requires_secret_output_and_scope_and_enforces_expiry_exclusivity() {
        assert!(
            Cli::try_parse_from([
                "d6e",
                "franchise",
                "service-key",
                "create",
                FRANCHISE_ID,
                "--name",
                "1SBC",
                "--scope",
                "organizations:write"
            ])
            .is_err(),
            "missing --secret-output must fail"
        );
        assert!(
            Cli::try_parse_from([
                "d6e",
                "franchise",
                "service-key",
                "create",
                FRANCHISE_ID,
                "--name",
                "1SBC",
                "--secret-output",
                "./key.json"
            ])
            .is_err(),
            "missing --scope must fail"
        );
        assert!(
            Cli::try_parse_from([
                "d6e",
                "organization",
                "service-key",
                "create",
                ORG_ID,
                "--name",
                "Org Key",
                "--scope",
                "deployments:write",
                "--expires-at",
                "2027-01-01T00:00:00Z",
                "--expires-in-days",
                "30",
                "--secret-output",
                "./key.json"
            ])
            .is_err(),
            "both expiry flags must conflict"
        );
        assert!(
            Cli::try_parse_from([
                "d6e",
                "franchise",
                "service-key",
                "create",
                FRANCHISE_ID,
                "--name",
                "1SBC",
                "--scope",
                "organizations:write",
                "--scope",
                "deployments:write",
                "--expires-in-days",
                "90",
                "--secret-output",
                "./key.json"
            ])
            .is_ok()
        );
    }

    #[test]
    fn create_request_validation_and_deduplication_match_policy() {
        let fields: ServiceKeyCreateFields = ServiceKeyCreateFields {
            name: " 1SBC Control ".to_owned(),
            scopes: vec![
                ServiceKeyScope::OrganizationsWrite,
                ServiceKeyScope::DeploymentsWrite,
                ServiceKeyScope::OrganizationsWrite,
            ],
            expires_at: Some("2027-01-01T00:00:00+09:00".to_owned()),
            expires_in_days: None,
            secret_output: "-".to_owned(),
        };
        let body: Value =
            serde_json::to_value(build_create_request(&fields).expect("valid request"))
                .expect("JSON request");
        assert_eq!(
            body,
            serde_json::json!({
                "name": "1SBC Control",
                "scopes": ["organizations:write", "deployments:write"],
                "expiresAt": "2027-01-01T00:00:00+09:00"
            })
        );

        assert!(validate_name("   ").is_err());
        assert!(validate_name("bad\nname").is_err());
        assert!(validate_name("bad\u{0085}name").is_err());
        assert!(validate_name("bad\u{202E}name").is_err());
        assert!(validate_iso_datetime("2027-01-01T00:00:00Z").is_ok());
        assert!(validate_iso_datetime("2028-02-29T00:00:00Z").is_ok());
        assert!(validate_iso_datetime("2027-01-01T00:00:00.123Z").is_ok());
        assert!(validate_iso_datetime("2027-01-01").is_err());
        assert!(validate_iso_datetime("2027-01-01T00:00:00").is_err());
        assert!(validate_iso_datetime("2027-13-01T00:00:00Z").is_err());
        assert!(validate_iso_datetime("2027-02-29T00:00:00Z").is_err());
        assert!(validate_iso_datetime("2027-04-31T00:00:00Z").is_err());
        assert!(validate_iso_datetime("0000-01-01T00:00:00Z").is_err());

        let zero_days: ServiceKeyCreateFields = ServiceKeyCreateFields {
            name: "Key".to_owned(),
            scopes: vec![ServiceKeyScope::BillingRead],
            expires_at: None,
            expires_in_days: Some(0),
            secret_output: "-".to_owned(),
        };
        assert!(build_create_request(&zero_days).is_err());

        let too_many_days: ServiceKeyCreateFields = ServiceKeyCreateFields {
            name: "Key".to_owned(),
            scopes: vec![ServiceKeyScope::BillingRead],
            expires_at: None,
            expires_in_days: Some(3651),
            secret_output: "-".to_owned(),
        };
        assert!(build_create_request(&too_many_days).is_err());
    }

    #[test]
    fn metadata_response_cannot_serialize_api_key_secret() {
        let body: String = format!(
            "{{\"serviceKey\":{FRANCHISE_KEY_BODY},\"apiKey\":\"d6em_unexpected_secret_value\"}}"
        );
        let response: ServiceKeyResponse = serde_json::from_str(&body).expect("metadata response");
        let output: String = serde_json::to_string(&response).expect("metadata JSON");
        assert!(!output.contains("apiKey"));
        assert!(!output.contains("d6em_unexpected_secret_value"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn existing_secret_file_blocks_service_key_create_before_post() {
        use std::fs;
        use std::time::Duration;

        use tempfile::tempdir;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("existing.json");
        fs::write(&path, "keep").expect("existing file");
        let (listener, client): (TcpListener, ApiClient) = test_client().await;
        let result: Result<(), crate::error::CliError> = run_franchise(
            &client,
            FranchiseServiceKeyCommand::Create {
                franchise_id: FRANCHISE_ID.to_owned(),
                fields: ServiceKeyCreateFields {
                    name: "1SBC".to_owned(),
                    scopes: vec![ServiceKeyScope::OrganizationsWrite],
                    expires_at: None,
                    expires_in_days: Some(90),
                    secret_output: path.to_str().expect("UTF-8 path").to_owned(),
                },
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
    async fn franchise_and_organization_service_key_operations_match_contract() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        use tempfile::tempdir;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let franchise_secret_path: std::path::PathBuf = directory.path().join("franchise-key.json");
        let org_secret_path: std::path::PathBuf = directory.path().join("org-key.json");
        let franchise_path_for_server: std::path::PathBuf = franchise_secret_path.clone();
        let org_path_for_server: std::path::PathBuf = org_secret_path.clone();
        let (listener, client): (TcpListener, ApiClient) = test_client().await;

        let server: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let franchise_base: String = format!("/api/v1/franchise/{FRANCHISE_ID}/service-keys");
            let org_base: String = format!("/api/v1/organizations/{ORG_ID}/service-keys");
            for step in 0..6 {
                let (mut stream, _): (TcpStream, SocketAddr) =
                    listener.accept().await.expect("service key request");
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
                        format!("GET {franchise_base} HTTP/1.1"),
                        None,
                        format!("{{\"serviceKeys\":[{FRANCHISE_KEY_BODY}]}}"),
                        "200 OK",
                    ),
                    1 => {
                        assert!(
                            franchise_path_for_server.exists(),
                            "sink prepared before POST"
                        );
                        let mode: u32 = fs::metadata(&franchise_path_for_server)
                            .expect("reserved file")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o600);
                        (
                            format!("POST {franchise_base} HTTP/1.1"),
                            Some(serde_json::json!({
                                "name": "1SBC Control Plane",
                                "scopes": ["organizations:write", "deployments:write"],
                                "expiresInDays": 90
                            })),
                            format!(
                                "{{\"serviceKey\":{FRANCHISE_KEY_BODY},\"apiKey\":\"d6em_fake_franchise_key_secret\"}}"
                            ),
                            "201 Created",
                        )
                    }
                    2 => (
                        format!("DELETE {franchise_base}/{KEY_ID} HTTP/1.1"),
                        None,
                        format!("{{\"serviceKey\":{FRANCHISE_KEY_BODY}}}"),
                        "200 OK",
                    ),
                    3 => (
                        format!("GET {org_base} HTTP/1.1"),
                        None,
                        format!("{{\"serviceKeys\":[{ORG_KEY_BODY}]}}"),
                        "200 OK",
                    ),
                    4 => {
                        assert!(org_path_for_server.exists(), "sink prepared before POST");
                        (
                            format!("POST {org_base} HTTP/1.1"),
                            Some(serde_json::json!({
                                "name": "Org CI",
                                "scopes": ["deployments:read"],
                                "expiresAt": "2027-01-01T00:00:00Z"
                            })),
                            format!(
                                "{{\"serviceKey\":{ORG_KEY_BODY},\"apiKey\":\"d6em_fake_org_key_secret\"}}"
                            ),
                            "201 Created",
                        )
                    }
                    5 => (
                        format!("DELETE {org_base}/{KEY_ID} HTTP/1.1"),
                        None,
                        format!("{{\"serviceKey\":{ORG_KEY_BODY}}}"),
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

        run_franchise(
            &client,
            FranchiseServiceKeyCommand::List {
                franchise_id: FRANCHISE_ID.to_owned(),
            },
        )
        .await
        .expect("franchise list");
        run_franchise(
            &client,
            FranchiseServiceKeyCommand::Create {
                franchise_id: FRANCHISE_ID.to_owned(),
                fields: ServiceKeyCreateFields {
                    name: "1SBC Control Plane".to_owned(),
                    scopes: vec![
                        ServiceKeyScope::OrganizationsWrite,
                        ServiceKeyScope::DeploymentsWrite,
                    ],
                    expires_at: None,
                    expires_in_days: Some(90),
                    secret_output: franchise_secret_path
                        .to_str()
                        .expect("UTF-8 path")
                        .to_owned(),
                },
            },
        )
        .await
        .expect("franchise create");
        run_franchise(
            &client,
            FranchiseServiceKeyCommand::Revoke {
                franchise_id: FRANCHISE_ID.to_owned(),
                key_id: KEY_ID.to_owned(),
            },
        )
        .await
        .expect("franchise revoke");

        run_organization(
            &client,
            OrganizationServiceKeyCommand::List {
                organization_id: ORG_ID.to_owned(),
            },
        )
        .await
        .expect("org list");
        run_organization(
            &client,
            OrganizationServiceKeyCommand::Create {
                organization_id: ORG_ID.to_owned(),
                fields: ServiceKeyCreateFields {
                    name: "Org CI".to_owned(),
                    scopes: vec![ServiceKeyScope::DeploymentsRead],
                    expires_at: Some("2027-01-01T00:00:00Z".to_owned()),
                    expires_in_days: None,
                    secret_output: org_secret_path.to_str().expect("UTF-8 path").to_owned(),
                },
            },
        )
        .await
        .expect("org create");
        run_organization(
            &client,
            OrganizationServiceKeyCommand::Revoke {
                organization_id: ORG_ID.to_owned(),
                key_id: KEY_ID.to_owned(),
            },
        )
        .await
        .expect("org revoke");

        server.await.expect("mock API");

        let franchise_doc: Value = serde_json::from_slice(
            &fs::read(&franchise_secret_path).expect("franchise secret file"),
        )
        .expect("franchise secret JSON");
        assert_eq!(franchise_doc["id"], KEY_ID);
        assert_eq!(franchise_doc["keyPrefix"], "d6em_12345678");
        assert_eq!(franchise_doc["apiKey"], "d6em_fake_franchise_key_secret");

        let org_doc: Value =
            serde_json::from_slice(&fs::read(&org_secret_path).expect("org secret file"))
                .expect("org secret JSON");
        assert_eq!(org_doc["id"], KEY_ID);
        assert_eq!(org_doc["keyPrefix"], "d6em_abcdef12");
        assert_eq!(org_doc["apiKey"], "d6em_fake_org_key_secret");
    }
}
