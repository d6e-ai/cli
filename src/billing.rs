use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::cli::{OrganizationBillingCommand, OrganizationBillingSettingsCommand};
use crate::client::{ApiClient, ApiResponse};
use crate::error::CliError;
use crate::organization::organization_path;
use crate::output;

const MAX_LIMIT_MICROS: u64 = 1_000_000_000_000;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingSettings {
    pub bots_overage_enabled: bool,
    pub bots_user_limit_micros: Option<String>,
    pub ai_overage_enabled: bool,
    pub ai_monthly_limit_micros: Option<String>,
    pub billing_suspended: bool,
    pub configured: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingSettingsResponse {
    pub settings: OrganizationBillingSettings,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingEstimate {
    pub total_jpy: String,
    pub lines: Vec<Value>,
    pub rates: Value,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingInvoice {
    pub id: String,
    pub status: String,
    pub number: Option<String>,
    pub total_jpy: String,
    pub credited_jpy: String,
    pub paid_jpy: String,
    pub balance_jpy: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingSeats {
    pub billed: u64,
    pub excluded: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationBillingSummaryResponse {
    pub period_key: String,
    pub running: bool,
    pub estimate: OrganizationBillingEstimate,
    pub invoice: Option<OrganizationBillingInvoice>,
    pub seats: OrganizationBillingSeats,
    pub settings: OrganizationBillingSettings,
}

fn validate_period(value: &str) -> Result<&str, CliError> {
    let trimmed: &str = value.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.len() != 7
        || bytes[4] != b'-'
        || !bytes[0..4].iter().all(|byte: &u8| byte.is_ascii_digit())
        || !bytes[5..7].iter().all(|byte: &u8| byte.is_ascii_digit())
    {
        return Err(CliError::InvalidInput {
            message: "period must be YYYY-MM".to_owned(),
        });
    }
    let month: u32 = trimmed[5..7]
        .parse::<u32>()
        .map_err(|_| CliError::InvalidInput {
            message: "period must be YYYY-MM".to_owned(),
        })?;
    if !(1..=12).contains(&month) {
        return Err(CliError::InvalidInput {
            message: "period must be YYYY-MM".to_owned(),
        });
    }
    Ok(trimmed)
}

fn validate_limit_micros(value: &str, field: &str) -> Result<String, CliError> {
    let trimmed: &str = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 13
        || !trimmed.bytes().all(|byte: u8| byte.is_ascii_digit())
    {
        return Err(CliError::InvalidInput {
            message: format!(
                "{field} must be a whole number of USD micros (0 to {MAX_LIMIT_MICROS})"
            ),
        });
    }
    let parsed: u64 = trimmed.parse::<u64>().map_err(|_| CliError::InvalidInput {
        message: format!("{field} must be a whole number of USD micros (0 to {MAX_LIMIT_MICROS})"),
    })?;
    if parsed > MAX_LIMIT_MICROS {
        return Err(CliError::InvalidInput {
            message: format!(
                "{field} must be a whole number of USD micros (0 to {MAX_LIMIT_MICROS})"
            ),
        });
    }
    Ok(parsed.to_string())
}

fn settings_patch(
    bots_overage_enabled: Option<bool>,
    bots_user_limit_micros: Option<String>,
    clear_bots_user_limit_micros: bool,
    ai_overage_enabled: Option<bool>,
    ai_monthly_limit_micros: Option<String>,
    clear_ai_monthly_limit_micros: bool,
) -> Result<Value, CliError> {
    let mut body: Map<String, Value> = Map::new();
    if let Some(enabled) = bots_overage_enabled {
        body.insert("botsOverageEnabled".to_owned(), Value::Bool(enabled));
    }
    if clear_bots_user_limit_micros {
        body.insert("botsUserLimitMicros".to_owned(), Value::Null);
    } else if let Some(limit) = bots_user_limit_micros {
        let normalized: String = validate_limit_micros(&limit, "botsUserLimitMicros")?;
        body.insert("botsUserLimitMicros".to_owned(), Value::String(normalized));
    }
    if let Some(enabled) = ai_overage_enabled {
        body.insert("aiOverageEnabled".to_owned(), Value::Bool(enabled));
    }
    if clear_ai_monthly_limit_micros {
        body.insert("aiMonthlyLimitMicros".to_owned(), Value::Null);
    } else if let Some(limit) = ai_monthly_limit_micros {
        let normalized: String = validate_limit_micros(&limit, "aiMonthlyLimitMicros")?;
        body.insert("aiMonthlyLimitMicros".to_owned(), Value::String(normalized));
    }
    if body.is_empty() {
        return Err(CliError::InvalidInput {
            message: "specify at least one billing setting to update".to_owned(),
        });
    }
    Ok(Value::Object(body))
}

pub async fn run(client: &ApiClient, command: OrganizationBillingCommand) -> Result<(), CliError> {
    match command {
        OrganizationBillingCommand::Show {
            organization_id,
            period,
        } => {
            let suffix: String = match period.as_deref() {
                Some(raw) => {
                    let valid: &str = validate_period(raw)?;
                    format!("/billing?period={valid}")
                }
                None => "/billing".to_owned(),
            };
            let path: String = organization_path(&organization_id, &suffix)?;
            let response: ApiResponse<OrganizationBillingSummaryResponse> =
                client.get(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        OrganizationBillingCommand::Settings(args) => run_settings(client, args.command).await,
    }
}

async fn run_settings(
    client: &ApiClient,
    command: OrganizationBillingSettingsCommand,
) -> Result<(), CliError> {
    match command {
        OrganizationBillingSettingsCommand::Show { organization_id } => {
            let path: String = organization_path(&organization_id, "/billing/settings")?;
            let response: ApiResponse<OrganizationBillingSettingsResponse> =
                client.get(&path).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
        OrganizationBillingSettingsCommand::Update {
            organization_id,
            bots_overage_enabled,
            bots_user_limit_micros,
            clear_bots_user_limit_micros,
            ai_overage_enabled,
            ai_monthly_limit_micros,
            clear_ai_monthly_limit_micros,
        } => {
            let path: String = organization_path(&organization_id, "/billing/settings")?;
            let body: Value = settings_patch(
                bots_overage_enabled,
                bots_user_limit_micros,
                clear_bots_user_limit_micros,
                ai_overage_enabled,
                ai_monthly_limit_micros,
                clear_ai_monthly_limit_micros,
            )?;
            let response: ApiResponse<OrganizationBillingSettingsResponse> =
                client.patch(&path, &body).await?;
            output::print_data(&response.value, response.request_id.as_deref())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use clap::Parser;
    use secrecy::SecretString;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use url::Url;

    use super::{run, settings_patch, validate_limit_micros, validate_period};
    use crate::cli::{
        Cli, OrganizationBillingCommand, OrganizationBillingSettingsArgs,
        OrganizationBillingSettingsCommand,
    };
    use crate::client::ApiClient;

    const ORG_ID: &str = "f58b3dc3-323a-4546-b3ca-567f43b7a032";
    const SETTINGS_BODY: &str = r#"{"botsOverageEnabled":true,"botsUserLimitMicros":"50000000","aiOverageEnabled":true,"aiMonthlyLimitMicros":null,"billingSuspended":false,"configured":true}"#;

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
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\nx-request-id: req-billing\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("send response");
    }

    #[test]
    fn billing_validation_enforces_period_micros_and_non_empty_patch() {
        assert_eq!(validate_period("2026-12").expect("valid period"), "2026-12");
        assert!(validate_period("2026-00").is_err());
        assert!(validate_period("2026-13").is_err());
        assert!(validate_period("2026-1").is_err());

        assert_eq!(
            validate_limit_micros("50000000", "botsUserLimitMicros").expect("valid micros"),
            "50000000"
        );
        assert_eq!(
            validate_limit_micros("1000000000000", "aiMonthlyLimitMicros").expect("max micros"),
            "1000000000000"
        );
        assert!(validate_limit_micros("1000000000001", "aiMonthlyLimitMicros").is_err());
        assert!(validate_limit_micros("-1", "aiMonthlyLimitMicros").is_err());
        assert!(validate_limit_micros("12.34", "aiMonthlyLimitMicros").is_err());

        let patch: Value = settings_patch(
            Some(true),
            Some("50000000".to_owned()),
            false,
            Some(false),
            None,
            true,
        )
        .expect("valid patch");
        assert_eq!(
            patch,
            serde_json::json!({
                "botsOverageEnabled": true,
                "botsUserLimitMicros": "50000000",
                "aiOverageEnabled": false,
                "aiMonthlyLimitMicros": null
            })
        );
        assert!(settings_patch(None, None, false, None, None, false).is_err());
        assert!(
            Cli::try_parse_from([
                "d6e",
                "organization",
                "billing",
                "settings",
                "update",
                ORG_ID,
                "--bots-user-limit-micros",
                "100",
                "--clear-bots-user-limit-micros"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn billing_show_and_settings_follow_api_contract() {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("API listener");
        let address: SocketAddr = listener.local_addr().expect("API address");
        let url: Url = Url::parse(&format!("http://{address}/")).expect("API URL");
        let client: ApiClient =
            ApiClient::new(url, SecretString::from("access-only".to_owned())).expect("API client");

        let server: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let base: String = format!("/api/v1/organizations/{ORG_ID}/billing");
            for step in 0..3 {
                let (mut stream, _): (TcpStream, SocketAddr) =
                    listener.accept().await.expect("billing request");
                let request: String = read_request(&mut stream).await;
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer access-only")
                );
                let request_line: &str = request.lines().next().expect("request line");
                let body: &str = request.split("\r\n\r\n").nth(1).unwrap_or("");
                let (expected_line, expected_body, response_body): (String, Option<Value>, String) =
                    match step {
                        0 => (
                            format!("GET {base}?period=2026-12 HTTP/1.1"),
                            None,
                            format!(
                                "{{\"periodKey\":\"2026-12\",\"running\":true,\"estimate\":{{\"totalJpy\":\"12000\",\"lines\":[],\"rates\":{{}}}},\"invoice\":null,\"seats\":{{\"billed\":2,\"excluded\":0}},\"settings\":{SETTINGS_BODY}}}"
                            ),
                        ),
                        1 => (
                            format!("GET {base}/settings HTTP/1.1"),
                            None,
                            format!("{{\"settings\":{SETTINGS_BODY}}}"),
                        ),
                        2 => (
                            format!("PATCH {base}/settings HTTP/1.1"),
                            Some(serde_json::json!({
                                "botsOverageEnabled": true,
                                "botsUserLimitMicros": "50000000",
                                "aiMonthlyLimitMicros": null
                            })),
                            format!("{{\"settings\":{SETTINGS_BODY}}}"),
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
                send_response(&mut stream, "200 OK", &response_body).await;
            }
        });

        run(
            &client,
            OrganizationBillingCommand::Show {
                organization_id: ORG_ID.to_owned(),
                period: Some("2026-12".to_owned()),
            },
        )
        .await
        .expect("billing show");
        run(
            &client,
            OrganizationBillingCommand::Settings(Box::new(OrganizationBillingSettingsArgs {
                command: OrganizationBillingSettingsCommand::Show {
                    organization_id: ORG_ID.to_owned(),
                },
            })),
        )
        .await
        .expect("billing settings show");
        run(
            &client,
            OrganizationBillingCommand::Settings(Box::new(OrganizationBillingSettingsArgs {
                command: OrganizationBillingSettingsCommand::Update {
                    organization_id: ORG_ID.to_owned(),
                    bots_overage_enabled: Some(true),
                    bots_user_limit_micros: Some("50000000".to_owned()),
                    clear_bots_user_limit_micros: false,
                    ai_overage_enabled: None,
                    ai_monthly_limit_micros: None,
                    clear_ai_monthly_limit_micros: true,
                },
            })),
        )
        .await
        .expect("billing settings update");

        server.await.expect("mock API");
    }
}
