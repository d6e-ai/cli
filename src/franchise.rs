use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::auth::access_token_from_store;
use crate::cli::{FranchiseCommand, FranchiseManagedOrgCommand};
use crate::client::{ApiClient, ApiResponse};
use crate::error::CliError;
use crate::organization::validate_uuid;
use crate::output;
use crate::token_store::TokenStore;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedOrganizationSummary {
    pub id: String,
    pub name: String,
    pub status: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FranchiseManagedOrganization {
    pub id: String,
    pub franchise_id: String,
    pub organization_id: String,
    pub created_by_user_id: Option<String>,
    pub created_at: String,
    pub organization: ManagedOrganizationSummary,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedOrganizationsResponse {
    pub managed_organizations: Vec<FranchiseManagedOrganization>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedOrganizationResponse {
    pub managed_organization: FranchiseManagedOrganization,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkManagedOrganizationRequest<'a> {
    organization_id: &'a str,
}

pub(crate) fn franchise_path(franchise_id: &str, suffix: &str) -> Result<String, CliError> {
    validate_uuid(franchise_id, "franchise_id")?;
    Ok(format!("api/v1/franchise/{franchise_id}{suffix}"))
}

pub async fn run(
    auth_url: &Url,
    store: &dyn TokenStore,
    command: FranchiseCommand,
) -> Result<(), CliError> {
    let access_token: SecretString = access_token_from_store(auth_url, store).await?;
    let client: ApiClient = ApiClient::new(auth_url.clone(), access_token)?;

    match command {
        FranchiseCommand::ServiceKey(args) => {
            crate::service_key::run_franchise(&client, args.command).await
        }
        FranchiseCommand::ManagedOrg(args) => run_managed_org(&client, args.command).await,
    }
}

pub async fn run_managed_org(
    client: &ApiClient,
    command: FranchiseManagedOrgCommand,
) -> Result<(), CliError> {
    match command {
        FranchiseManagedOrgCommand::List { franchise_id } => {
            let path: String = franchise_path(&franchise_id, "/managed-organizations")?;
            let response: ApiResponse<ManagedOrganizationsResponse> = client.get(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        FranchiseManagedOrgCommand::Link {
            franchise_id,
            organization_id,
        } => {
            let path: String = franchise_path(&franchise_id, "/managed-organizations")?;
            validate_uuid(&organization_id, "organization_id")?;
            let body: LinkManagedOrganizationRequest<'_> = LinkManagedOrganizationRequest {
                organization_id: &organization_id,
            };
            let response: ApiResponse<ManagedOrganizationResponse> =
                client.post(&path, &body).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use secrecy::SecretString;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use url::Url;

    use super::{franchise_path, run_managed_org};
    use crate::cli::FranchiseManagedOrgCommand;
    use crate::client::ApiClient;

    const FRANCHISE_ID: &str = "11111111-2222-4333-8444-555555555555";
    const ORG_ID: &str = "f58b3dc3-323a-4546-b3ca-567f43b7a032";
    const LINK_ITEM: &str = r#"{"id":"22222222-3333-4444-8555-666666666666","franchiseId":"11111111-2222-4333-8444-555555555555","organizationId":"f58b3dc3-323a-4546-b3ca-567f43b7a032","createdByUserId":"99999999-8888-4777-8666-555555555555","createdAt":"2026-12-13T00:00:00.000Z","organization":{"id":"f58b3dc3-323a-4546-b3ca-567f43b7a032","name":"Customer Org","status":"active"}}"#;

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

    async fn send_response(stream: &mut TcpStream, status: &str, body: &str) {
        let response: String = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: req-franchise\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("send response");
    }

    #[test]
    fn franchise_paths_reject_invalid_uuids() {
        assert_eq!(
            franchise_path(FRANCHISE_ID, "/managed-organizations").expect("franchise path"),
            format!("api/v1/franchise/{FRANCHISE_ID}/managed-organizations")
        );
        assert!(franchise_path("../organizations", "").is_err());
        assert!(franchise_path("not-a-uuid", "/service-keys").is_err());
    }

    #[tokio::test]
    async fn managed_org_list_and_link_follow_api_contract() {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("API listener");
        let address: SocketAddr = listener.local_addr().expect("API address");
        let url: Url = Url::parse(&format!("http://{address}/")).expect("API URL");
        let client: ApiClient =
            ApiClient::new(url, SecretString::from("access-only".to_owned())).expect("API client");

        let server: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let expected_path: String =
                format!("/api/v1/franchise/{FRANCHISE_ID}/managed-organizations");

            let (mut first, _): (TcpStream, SocketAddr) =
                listener.accept().await.expect("GET request");
            let get_request: String = read_request(&mut first).await;
            assert!(get_request.starts_with(&format!("GET {expected_path} HTTP/1.1")));
            assert!(
                get_request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer access-only")
            );
            send_response(
                &mut first,
                "200 OK",
                &format!("{{\"managedOrganizations\":[{LINK_ITEM}]}}"),
            )
            .await;

            let (mut second, _): (TcpStream, SocketAddr) =
                listener.accept().await.expect("POST request");
            let post_request: String = read_request(&mut second).await;
            assert!(post_request.starts_with(&format!("POST {expected_path} HTTP/1.1")));
            let body: &str = post_request.split("\r\n\r\n").nth(1).expect("JSON body");
            let parsed: Value = serde_json::from_str(body).expect("JSON payload");
            assert_eq!(parsed, serde_json::json!({ "organizationId": ORG_ID }));
            send_response(
                &mut second,
                "201 Created",
                &format!("{{\"managedOrganization\":{LINK_ITEM}}}"),
            )
            .await;
        });

        run_managed_org(
            &client,
            FranchiseManagedOrgCommand::List {
                franchise_id: FRANCHISE_ID.to_owned(),
            },
        )
        .await
        .expect("list managed orgs");
        run_managed_org(
            &client,
            FranchiseManagedOrgCommand::Link {
                franchise_id: FRANCHISE_ID.to_owned(),
                organization_id: ORG_ID.to_owned(),
            },
        )
        .await
        .expect("link managed org");
        server.await.expect("mock API");
    }

    #[tokio::test]
    async fn managed_org_link_rejects_invalid_organization_uuid() {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("API listener");
        let address: SocketAddr = listener.local_addr().expect("API address");
        let url: Url = Url::parse(&format!("http://{address}/")).expect("API URL");
        let client: ApiClient =
            ApiClient::new(url, SecretString::from("access-only".to_owned())).expect("API client");

        let result: Result<(), crate::error::CliError> = run_managed_org(
            &client,
            FranchiseManagedOrgCommand::Link {
                franchise_id: FRANCHISE_ID.to_owned(),
                organization_id: "not-a-uuid".to_owned(),
            },
        )
        .await;
        assert!(result.is_err());
    }
}
