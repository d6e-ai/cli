use std::io::Write;

#[cfg(unix)]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth_client::{AuthClientMetadata, AuthClientSecretResponse};
use crate::deployment::{
    CreateDeploymentSecretResponse, DeploymentBootstrapSecret, DeploymentMetadata,
    DeploymentSshSetupSecret, ProvisionedAuthClientSecret,
};
use crate::error::CliError;
use crate::output::{ResponseMeta, SuccessEnvelope};
use crate::service_key::{ServiceKeyMetadata, ServiceKeySecretResponse};

pub enum PreparedSecretOutput {
    Stdout,
    #[cfg(unix)]
    File {
        file: File,
        path: PathBuf,
        retain: bool,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretData<'a> {
    client: &'a AuthClientMetadata,
    client_id: &'a str,
    client_secret: &'a str,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretFileData<'a> {
    client_id: &'a str,
    client_secret: &'a str,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileResult<'a> {
    client: &'a AuthClientMetadata,
    secret_output: &'a Path,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceKeyStdoutData<'a> {
    service_key: &'a ServiceKeyMetadata,
    api_key: &'a str,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceKeyFileData<'a> {
    id: &'a str,
    key_prefix: &'a str,
    api_key: &'a str,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceKeyFileResult<'a> {
    service_key: &'a ServiceKeyMetadata,
    secret_output: &'a Path,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentBootstrapView<'a> {
    report_url: &'a str,
    bootstrap_token: &'a str,
    callback_token: &'a str,
    expires_at: &'a str,
    install_command: &'a str,
    cloud_init: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_token_source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bots_enrollment_token: Option<&'a str>,
}

impl<'a> From<&'a DeploymentBootstrapSecret> for DeploymentBootstrapView<'a> {
    fn from(secret: &'a DeploymentBootstrapSecret) -> Self {
        Self {
            report_url: &secret.report_url,
            bootstrap_token: secret.bootstrap_token.expose_secret(),
            callback_token: secret.callback_token.expose_secret(),
            expires_at: &secret.expires_at,
            install_command: secret.install_command.expose_secret(),
            cloud_init: secret.cloud_init.expose_secret(),
            enrollment_token_source: secret.enrollment_token_source.as_deref(),
            bots_enrollment_token: secret
                .bots_enrollment_token
                .as_ref()
                .map(|value: &SecretString| value.expose_secret()),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProvisionedAuthClientView<'a> {
    id: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
    redirect_uris: &'a [String],
}

impl<'a> From<&'a ProvisionedAuthClientSecret> for ProvisionedAuthClientView<'a> {
    fn from(secret: &'a ProvisionedAuthClientSecret) -> Self {
        Self {
            id: &secret.id,
            client_id: &secret.client_id,
            client_secret: secret.client_secret.expose_secret(),
            redirect_uris: &secret.redirect_uris,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentSshSetupView<'a> {
    host: &'a str,
    port: u16,
    username: &'a str,
    public_key: &'a str,
    authorized_keys_entry: &'a str,
    host_key_fingerprint: Option<&'a str>,
    ephemeral_private_key_pem: Option<&'a str>,
}

impl<'a> From<&'a DeploymentSshSetupSecret> for DeploymentSshSetupView<'a> {
    fn from(secret: &'a DeploymentSshSetupSecret) -> Self {
        Self {
            host: &secret.host,
            port: secret.port,
            username: &secret.username,
            public_key: &secret.public_key,
            authorized_keys_entry: &secret.authorized_keys_entry,
            host_key_fingerprint: secret.host_key_fingerprint.as_deref(),
            ephemeral_private_key_pem: secret
                .ephemeral_private_key_pem
                .as_ref()
                .map(|value: &SecretString| value.expose_secret()),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentStdoutData<'a> {
    deployment: &'a DeploymentMetadata,
    bootstrap: DeploymentBootstrapView<'a>,
    auth_client: Option<ProvisionedAuthClientView<'a>>,
    ssh_setup: Option<DeploymentSshSetupView<'a>>,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentFileData<'a> {
    deployment_id: &'a str,
    bootstrap: DeploymentBootstrapView<'a>,
    auth_client: Option<ProvisionedAuthClientView<'a>>,
    ssh_setup: Option<DeploymentSshSetupView<'a>>,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentFileResult<'a> {
    deployment: &'a DeploymentMetadata,
    secret_output: &'a Path,
}

impl PreparedSecretOutput {
    pub fn prepare(value: &str) -> Result<Self, CliError> {
        if value == "-" {
            return Ok(Self::Stdout);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let path: PathBuf = PathBuf::from(value);
            let file: File = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            let mut output: Self = Self::File {
                file,
                path,
                retain: false,
            };
            if let Self::File { file, .. } = &mut output {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(output)
        }

        #[cfg(not(unix))]
        {
            let _unused: &str = value;
            Err(CliError::InvalidInput {
                message: "file secret output is unavailable on this platform; use --secret-output - explicitly"
                    .to_owned(),
            })
        }
    }

    pub fn decode_secret_response<T>(mut self, raw: &[u8]) -> Result<(Self, T), CliError>
    where
        T: DeserializeOwned,
    {
        match serde_json::from_slice::<T>(raw) {
            Ok(parsed) => Ok((self, parsed)),
            Err(_) => Err(self.persist_raw_recovery(raw)),
        }
    }

    fn persist_raw_recovery(&mut self, raw: &[u8]) -> CliError {
        match self {
            Self::Stdout => {
                let _unused: &[u8] = raw;
                CliError::SecretDecode {
                    saved_to_file: false,
                }
            }
            #[cfg(unix)]
            Self::File { file, retain, .. } => {
                // Keep the reserved file and write the raw server payload so a
                // schema mismatch never loses a one-time secret.
                *retain = true;
                let wrote: bool = file.write_all(raw).is_ok() && file.sync_all().is_ok();
                if wrote {
                    CliError::SecretDecode {
                        saved_to_file: true,
                    }
                } else {
                    CliError::SecretPersistence
                }
            }
        }
    }

    pub fn emit(
        self,
        response: &AuthClientSecretResponse,
        request_id: Option<&str>,
    ) -> Result<(), CliError> {
        self.emit_split(
            || SecretData {
                client: &response.client,
                client_id: &response.client_id,
                client_secret: response.client_secret.expose_secret(),
            },
            #[cfg(unix)]
            || SecretFileData {
                client_id: &response.client_id,
                client_secret: response.client_secret.expose_secret(),
            },
            #[cfg(unix)]
            |path: &Path| {
                let result: FileResult<'_> = FileResult {
                    client: &response.client,
                    secret_output: path,
                };
                crate::output::print_data(&result, request_id)
            },
            request_id,
        )
    }

    pub fn emit_service_key(
        self,
        response: &ServiceKeySecretResponse,
        request_id: Option<&str>,
    ) -> Result<(), CliError> {
        self.emit_split(
            || ServiceKeyStdoutData {
                service_key: &response.service_key,
                api_key: response.api_key.expose_secret(),
            },
            #[cfg(unix)]
            || ServiceKeyFileData {
                id: &response.service_key.id,
                key_prefix: &response.service_key.key_prefix,
                api_key: response.api_key.expose_secret(),
            },
            #[cfg(unix)]
            |path: &Path| {
                let result: ServiceKeyFileResult<'_> = ServiceKeyFileResult {
                    service_key: &response.service_key,
                    secret_output: path,
                };
                crate::output::print_data(&result, request_id)
            },
            request_id,
        )
    }

    pub fn emit_deployment(
        self,
        response: &CreateDeploymentSecretResponse,
        request_id: Option<&str>,
    ) -> Result<(), CliError> {
        self.emit_split(
            || DeploymentStdoutData {
                deployment: &response.deployment,
                bootstrap: DeploymentBootstrapView::from(&response.bootstrap),
                auth_client: response
                    .auth_client
                    .as_ref()
                    .map(ProvisionedAuthClientView::from),
                ssh_setup: response
                    .ssh_setup
                    .as_ref()
                    .map(DeploymentSshSetupView::from),
            },
            #[cfg(unix)]
            || DeploymentFileData {
                deployment_id: &response.deployment.id,
                bootstrap: DeploymentBootstrapView::from(&response.bootstrap),
                auth_client: response
                    .auth_client
                    .as_ref()
                    .map(ProvisionedAuthClientView::from),
                ssh_setup: response
                    .ssh_setup
                    .as_ref()
                    .map(DeploymentSshSetupView::from),
            },
            #[cfg(unix)]
            |path: &Path| {
                let result: DeploymentFileResult<'_> = DeploymentFileResult {
                    deployment: &response.deployment,
                    secret_output: path,
                };
                crate::output::print_data(&result, request_id)
            },
            request_id,
        )
    }

    #[cfg(unix)]
    fn emit_split<StdoutData, FileSecret>(
        mut self,
        build_stdout: impl FnOnce() -> StdoutData,
        build_file_secret: impl FnOnce() -> FileSecret,
        print_file_summary: impl FnOnce(&Path) -> Result<(), CliError>,
        request_id: Option<&str>,
    ) -> Result<(), CliError>
    where
        StdoutData: Serialize,
        FileSecret: Serialize,
    {
        match &mut self {
            Self::Stdout => {
                let data: StdoutData = build_stdout();
                let envelope: SuccessEnvelope<'_, StdoutData> = SuccessEnvelope {
                    data: &data,
                    meta: ResponseMeta {
                        request_id,
                        api_version: "v1",
                    },
                };
                let stdout: std::io::Stdout = std::io::stdout();
                let mut writer: std::io::StdoutLock<'_> = stdout.lock();
                write_json_line(&mut writer, &envelope)?;
            }
            Self::File {
                file, path, retain, ..
            } => {
                // Once the API has returned a secret, keep the file even if a
                // later write fails. It may contain the only recoverable copy.
                *retain = true;
                let secret: FileSecret = build_file_secret();
                write_json_line(file, &secret)?;
                file.sync_all().map_err(|_| CliError::SecretPersistence)?;
                print_file_summary(path.as_path())?;
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn emit_split<StdoutData>(
        self,
        build_stdout: impl FnOnce() -> StdoutData,
        request_id: Option<&str>,
    ) -> Result<(), CliError>
    where
        StdoutData: Serialize,
    {
        match self {
            Self::Stdout => {
                let data: StdoutData = build_stdout();
                let envelope: SuccessEnvelope<'_, StdoutData> = SuccessEnvelope {
                    data: &data,
                    meta: ResponseMeta {
                        request_id,
                        api_version: "v1",
                    },
                };
                let stdout: std::io::Stdout = std::io::stdout();
                let mut writer: std::io::StdoutLock<'_> = stdout.lock();
                write_json_line(&mut writer, &envelope)?;
            }
        }
        Ok(())
    }
}

fn write_json_line<T>(writer: &mut impl Write, data: &T) -> Result<(), CliError>
where
    T: Serialize,
{
    serde_json::to_writer(&mut *writer, data).map_err(|_| CliError::SecretPersistence)?;
    writer
        .write_all(b"\n")
        .map_err(|_| CliError::SecretPersistence)
}

impl Drop for PreparedSecretOutput {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Self::File {
            file,
            path,
            retain: false,
            ..
        } = self
        {
            use std::os::unix::fs::MetadataExt;

            if let (Ok(opened), Ok(current)) = (file.metadata(), std::fs::symlink_metadata(&*path))
                && opened.dev() == current.dev()
                && opened.ino() == current.ino()
            {
                let _result: Result<(), std::io::Error> = std::fs::remove_file(&*path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;

    use secrecy::SecretString;
    use serde_json::Value;
    #[cfg(unix)]
    use tempfile::tempdir;

    #[cfg(unix)]
    use super::PreparedSecretOutput;
    use super::{SecretData, ServiceKeyStdoutData, write_json_line};
    use crate::auth_client::{AuthClientMetadata, AuthClientSecretResponse};
    #[cfg(unix)]
    use crate::deployment::{
        CreateDeploymentSecretResponse, DeploymentBootstrapSecret, DeploymentMetadata,
    };
    #[cfg(unix)]
    use crate::error::CliError;
    use crate::service_key::{ServiceKeyMetadata, ServiceKeySecretResponse};

    fn fake_response() -> AuthClientSecretResponse {
        AuthClientSecretResponse {
            client: AuthClientMetadata {
                id: "5c7a1ad6-fd92-4c48-b37d-7e62d504c96f".to_owned(),
                organization_id: "f58b3dc3-323a-4546-b3ca-567f43b7a032".to_owned(),
                client_id: "d6e_0123456789abcdef0123456789abcdef".to_owned(),
                name: "Example".to_owned(),
                redirect_uris: Vec::new(),
                allowed_email_domains: None,
                status: "active".to_owned(),
                created_at: "2026-09-24T00:00:00.000Z".to_owned(),
                updated_at: "2026-09-24T00:00:00.000Z".to_owned(),
            },
            client_id: "d6e_0123456789abcdef0123456789abcdef".to_owned(),
            client_secret: SecretString::from("fake-one-time-secret".to_owned()),
        }
    }

    fn fake_service_key_response() -> ServiceKeySecretResponse {
        ServiceKeySecretResponse {
            service_key: ServiceKeyMetadata {
                id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
                scope_type: "franchise".to_owned(),
                organization_id: None,
                franchise_id: Some("11111111-2222-4333-8444-555555555555".to_owned()),
                acting_user_id: "99999999-8888-4777-8666-555555555555".to_owned(),
                name: "1SBC".to_owned(),
                key_prefix: "d6em_12345678".to_owned(),
                scopes: vec!["organizations:write".to_owned()],
                status: "active".to_owned(),
                expires_at: None,
                last_used_at: None,
                revoked_at: None,
                created_by_user_id: Some("99999999-8888-4777-8666-555555555555".to_owned()),
                created_at: "2026-12-13T00:00:00.000Z".to_owned(),
                updated_at: "2026-12-13T00:00:00.000Z".to_owned(),
            },
            api_key: SecretString::from("d6em_12345678_fake_one_time_secret".to_owned()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn uncommitted_reservation_is_removed_and_existing_file_is_not_overwritten() {
        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("secret.json");
        let destination: &str = path.to_str().expect("UTF-8 path");
        let output: PreparedSecretOutput =
            PreparedSecretOutput::prepare(destination).expect("reserve file");
        assert!(path.exists());
        drop(output);
        assert!(!path.exists());

        fs::write(&path, "existing content").expect("existing file");
        assert!(PreparedSecretOutput::prepare(destination).is_err());
        assert_eq!(
            fs::read_to_string(&path).expect("read file"),
            "existing content"
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_sink_uses_owner_only_mode_and_writes_one_time_secret() {
        use std::os::unix::fs::PermissionsExt;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("secret.json");
        let output: PreparedSecretOutput =
            PreparedSecretOutput::prepare(path.to_str().expect("UTF-8 path"))
                .expect("reserve file");
        let mode: u32 = fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        output
            .emit(&fake_response(), Some("request-1"))
            .expect("save secret");
        let contents: String = fs::read_to_string(&path).expect("saved secret");
        let document: Value = serde_json::from_str(&contents).expect("secret JSON");
        assert_eq!(document["clientId"], "d6e_0123456789abcdef0123456789abcdef");
        assert_eq!(document["clientSecret"], "fake-one-time-secret");
        assert!(document.get("client").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn service_key_file_sink_writes_only_secret_payload_with_0600() {
        use std::os::unix::fs::PermissionsExt;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("service-key.json");
        let output: PreparedSecretOutput =
            PreparedSecretOutput::prepare(path.to_str().expect("UTF-8 path"))
                .expect("reserve file");
        let mode: u32 = fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        output
            .emit_service_key(&fake_service_key_response(), Some("req-sk"))
            .expect("save service key");
        let contents: String = fs::read_to_string(&path).expect("saved secret");
        let document: Value = serde_json::from_str(&contents).expect("secret JSON");
        assert_eq!(document["id"], "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        assert_eq!(document["keyPrefix"], "d6em_12345678");
        assert_eq!(document["apiKey"], "d6em_12345678_fake_one_time_secret");
        assert!(document.get("serviceKey").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn deployment_file_sink_writes_bootstrap_artifacts_with_0600() {
        use std::os::unix::fs::PermissionsExt;

        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("deployment.json");
        let output: PreparedSecretOutput =
            PreparedSecretOutput::prepare(path.to_str().expect("UTF-8 path"))
                .expect("reserve file");
        let mode: u32 = fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let response: CreateDeploymentSecretResponse = CreateDeploymentSecretResponse {
            deployment: DeploymentMetadata {
                id: "01941234-5678-7abc-8def-0123456789ab".to_owned(),
                organization_id: "f58b3dc3-323a-4546-b3ca-567f43b7a032".to_owned(),
                created_by_user_id: None,
                product: "bots".to_owned(),
                mode: "bootstrap".to_owned(),
                status: "awaiting_host".to_owned(),
                name: "Bot 1".to_owned(),
                brand: None,
                public_origin: None,
                ssh: None,
                provisioned_auth_client_id: None,
                provisioned_host_id: None,
                endpoint_url: None,
                error_code: None,
                error_message: None,
                bootstrap_token_expires_at: None,
                bootstrap_token_consumed_at: None,
                callback_token_expires_at: None,
                created_at: "2026-12-13T00:00:00.000Z".to_owned(),
                updated_at: "2026-12-13T00:00:00.000Z".to_owned(),
                started_at: None,
                finished_at: None,
            },
            bootstrap: DeploymentBootstrapSecret {
                report_url: "https://www.d6e.ai/api/v1/deployments/01941234-5678-7abc-8def-0123456789ab/report".to_owned(),
                bootstrap_token: SecretString::from("d6ed_fake_bootstrap".to_owned()),
                callback_token: SecretString::from("d6er_fake_callback".to_owned()),
                expires_at: "2026-12-13T01:00:00.000Z".to_owned(),
                install_command: SecretString::from("sh -eu -c 'echo ok'".to_owned()),
                cloud_init: SecretString::from("#cloud-config\n".to_owned()),
                enrollment_token_source: Some("auto".to_owned()),
                bots_enrollment_token: Some(SecretString::from("d6et_fake_auto_token".to_owned())),
            },
            auth_client: None,
            ssh_setup: None,
        };
        output
            .emit_deployment(&response, Some("req-dep"))
            .expect("save deployment secret");
        let contents: String = fs::read_to_string(&path).expect("saved secret");
        let document: Value = serde_json::from_str(&contents).expect("secret JSON");
        assert_eq!(
            document["deploymentId"],
            "01941234-5678-7abc-8def-0123456789ab"
        );
        assert_eq!(
            document["bootstrap"]["bootstrapToken"],
            "d6ed_fake_bootstrap"
        );
        assert_eq!(
            document["bootstrap"]["botsEnrollmentToken"],
            "d6et_fake_auto_token"
        );
        assert!(document["authClient"].is_null());
        assert!(document["sshSetup"].is_null());
    }

    #[cfg(unix)]
    #[test]
    fn failed_secret_write_keeps_reserved_file_for_recovery() {
        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("secret.json");
        fs::write(&path, "").expect("file fixture");
        let file: fs::File = fs::OpenOptions::new()
            .read(true)
            .open(&path)
            .expect("read-only descriptor");
        let output: PreparedSecretOutput = PreparedSecretOutput::File {
            file,
            path: path.clone(),
            retain: false,
        };
        let error: CliError = output
            .emit(&fake_response(), None)
            .expect_err("write should fail");
        assert_eq!(error.code(), "secret_output_error");
        assert!(path.exists(), "response may contain the only secret copy");
    }

    #[cfg(unix)]
    #[test]
    fn decode_failure_persists_raw_bytes_in_reserved_file_and_is_not_retryable() {
        let directory: tempfile::TempDir = tempdir().expect("temp directory");
        let path: std::path::PathBuf = directory.path().join("recovery.json");
        let output: PreparedSecretOutput =
            PreparedSecretOutput::prepare(path.to_str().expect("UTF-8 path"))
                .expect("reserve file");
        let raw_payload: &[u8] = br#"{"unexpectedShape":true,"apiKey":"d6em_must_not_be_lost"}"#;
        let error: CliError = output
            .decode_secret_response::<ServiceKeySecretResponse>(raw_payload)
            .err()
            .expect("decode failure expected");
        assert_eq!(error.code(), "secret_decode_error");
        assert_eq!(error.exit_code(), 8);
        assert!(!error.retryable());
        assert!(!error.to_string().contains("d6em_must_not_be_lost"));
        assert!(
            path.exists(),
            "reserved file must be kept on decode failure"
        );
        let saved: Vec<u8> = fs::read(&path).expect("raw recovery bytes");
        assert_eq!(saved.as_slice(), raw_payload);
    }

    #[test]
    fn explicit_stdout_document_contains_secret() {
        let response: AuthClientSecretResponse = fake_response();
        let data: SecretData<'_> = SecretData {
            client: &response.client,
            client_id: &response.client_id,
            client_secret: "fake-one-time-secret",
        };
        let mut writer: Vec<u8> = Vec::new();
        write_json_line(&mut writer, &data).expect("JSON output");
        let document: Value = serde_json::from_slice(&writer).expect("JSON document");
        assert_eq!(document["clientSecret"], "fake-one-time-secret");

        let sk_response: ServiceKeySecretResponse = fake_service_key_response();
        let sk_data: ServiceKeyStdoutData<'_> = ServiceKeyStdoutData {
            service_key: &sk_response.service_key,
            api_key: "d6em_12345678_fake_one_time_secret",
        };
        let mut sk_writer: Vec<u8> = Vec::new();
        write_json_line(&mut sk_writer, &sk_data).expect("service key JSON output");
        let sk_doc: Value = serde_json::from_slice(&sk_writer).expect("service key JSON");
        assert_eq!(sk_doc["apiKey"], "d6em_12345678_fake_one_time_secret");
    }
}
