use clap::{Args, Parser, Subcommand, ValueEnum};
use url::Url;

#[derive(Debug, Parser)]
#[command(name = "d6e", version, about = "D6E user self-service CLI")]
pub struct Cli {
    /// Base URL of D6E Auth.
    #[arg(
        long,
        global = true,
        env = "D6E_AUTH_URL",
        default_value = "https://www.d6e.ai"
    )]
    pub auth_url: Url,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in and manage the local CLI session.
    Auth(AuthArgs),
    /// Show or update your own personal profile.
    Personal(PersonalArgs),
    /// Manage organizations you belong to.
    Organization(Box<OrganizationArgs>),
    /// Manage franchises, franchise service keys, and managed organizations.
    Franchise(Box<FranchiseArgs>),
}

#[derive(Debug, Args)]
pub struct OrganizationArgs {
    #[command(subcommand)]
    pub command: OrganizationCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationCommand {
    /// List your current organization memberships.
    List,
    /// Show one organization.
    Show { organization_id: String },
    /// Create an organization and become its owner.
    Create {
        #[arg(long)]
        name: String,
    },
    /// Change an organization's name.
    Update {
        organization_id: String,
        #[arg(long)]
        name: String,
    },
    /// Read or update the organization's billing profile.
    Profile(Box<OrganizationProfileArgs>),
    /// Manage organization-owned Auth Clients.
    AuthClient(Box<AuthClientArgs>),
    /// Manage organization-scoped M2M service API keys.
    ServiceKey(Box<OrganizationServiceKeyArgs>),
    /// Manage organization instance deployments.
    Deployment(Box<OrganizationDeploymentArgs>),
    /// Show organization billing and manage billing settings.
    Billing(Box<OrganizationBillingArgs>),
}

#[derive(Debug, Args)]
pub struct AuthClientArgs {
    #[command(subcommand)]
    pub command: AuthClientCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuthClientCommand {
    /// List Auth Client metadata (never secrets).
    List { organization_id: String },
    /// Show one Auth Client by UUID or client ID.
    Show {
        organization_id: String,
        client_id: String,
    },
    /// Create an Auth Client; its secret is returned only once.
    Create {
        organization_id: String,
        #[arg(long)]
        name: String,
        #[arg(long = "redirect-uri")]
        redirect_uris: Vec<String>,
        #[arg(long = "allowed-email-domain")]
        allowed_email_domains: Vec<String>,
        #[arg(long, value_enum, default_value_t = AuthClientStatus::Active)]
        status: AuthClientStatus,
        /// New file to create, or '-' to explicitly print the secret to stdout.
        #[arg(long, value_name = "NEW_FILE_OR_DASH")]
        secret_output: String,
    },
    /// Change only the specified Auth Client metadata fields.
    Update {
        organization_id: String,
        client_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long = "redirect-uri", conflicts_with = "clear_redirect_uris")]
        redirect_uris: Vec<String>,
        #[arg(long)]
        clear_redirect_uris: bool,
        #[arg(
            long = "allowed-email-domain",
            conflicts_with = "clear_allowed_email_domains"
        )]
        allowed_email_domains: Vec<String>,
        #[arg(long)]
        clear_allowed_email_domains: bool,
        #[arg(long, value_enum)]
        status: Option<AuthClientStatus>,
    },
    /// Disable an Auth Client without deleting it.
    Revoke {
        organization_id: String,
        client_id: String,
    },
    /// Rotate a secret; the new value is returned only once.
    RotateSecret {
        organization_id: String,
        client_id: String,
        /// New file to create, or '-' to explicitly print the secret to stdout.
        #[arg(long, value_name = "NEW_FILE_OR_DASH")]
        secret_output: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AuthClientStatus {
    Active,
    Inactive,
}

impl AuthClientStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
        }
    }
}

#[derive(Debug, Args)]
pub struct OrganizationProfileArgs {
    #[command(subcommand)]
    pub command: OrganizationProfileCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationProfileCommand {
    /// Show the profile, including its current version and tax IDs.
    Show { organization_id: String },
    /// Patch only specified profile fields using the latest ETag.
    Update {
        organization_id: String,
        #[command(flatten)]
        fields: Box<ProfileUpdateFields>,
    },
}

#[derive(Debug, Args)]
pub struct ProfileUpdateFields {
    #[arg(long, conflicts_with = "clear_legal_name")]
    pub legal_name: Option<String>,
    #[arg(long)]
    pub clear_legal_name: bool,
    #[arg(long, conflicts_with = "clear_country")]
    pub country: Option<String>,
    #[arg(long)]
    pub clear_country: bool,
    #[arg(long, conflicts_with = "clear_billing_email")]
    pub billing_email: Option<String>,
    #[arg(long)]
    pub clear_billing_email: bool,
    #[arg(long, conflicts_with = "clear_phone")]
    pub phone: Option<String>,
    #[arg(long)]
    pub clear_phone: bool,
    #[arg(long, conflicts_with_all = ["address_line1", "address_line2", "address_city", "address_state", "address_postal_code", "clear_address_line1", "clear_address_line2", "clear_address_city", "clear_address_state", "clear_address_postal_code"])]
    pub clear_address: bool,
    #[arg(long, conflicts_with = "clear_address_line1")]
    pub address_line1: Option<String>,
    #[arg(long)]
    pub clear_address_line1: bool,
    #[arg(long, conflicts_with = "clear_address_line2")]
    pub address_line2: Option<String>,
    #[arg(long)]
    pub clear_address_line2: bool,
    #[arg(long, conflicts_with = "clear_address_city")]
    pub address_city: Option<String>,
    #[arg(long)]
    pub clear_address_city: bool,
    #[arg(long, conflicts_with = "clear_address_state")]
    pub address_state: Option<String>,
    #[arg(long)]
    pub clear_address_state: bool,
    #[arg(long, conflicts_with = "clear_address_postal_code")]
    pub address_postal_code: Option<String>,
    #[arg(long)]
    pub clear_address_postal_code: bool,
}

#[derive(Debug, Args)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Sign in using a browser and PKCE S256.
    Login {
        /// Print the sign-in URL instead of opening a browser.
        #[arg(long)]
        no_open: bool,
    },
    /// Check the current CLI session with D6E Auth.
    Status,
    /// Remove this machine's CLI session.
    Logout,
}

#[derive(Debug, Args)]
pub struct PersonalArgs {
    #[command(subcommand)]
    pub command: PersonalCommand,
}

#[derive(Debug, Subcommand)]
pub enum PersonalCommand {
    /// Show your own name and email address.
    Show,
    /// Update your own display name.
    Update {
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct FranchiseArgs {
    #[command(subcommand)]
    pub command: FranchiseCommand,
}

#[derive(Debug, Subcommand)]
pub enum FranchiseCommand {
    /// Manage franchise-scoped M2M service API keys.
    ServiceKey(Box<FranchiseServiceKeyArgs>),
    /// List or link organizations managed by a franchise.
    ManagedOrg(Box<FranchiseManagedOrgArgs>),
}

#[derive(Debug, Args)]
pub struct FranchiseServiceKeyArgs {
    #[command(subcommand)]
    pub command: FranchiseServiceKeyCommand,
}

#[derive(Debug, Subcommand)]
pub enum FranchiseServiceKeyCommand {
    /// List franchise service key metadata (never secrets).
    List { franchise_id: String },
    /// Create a franchise service key; its secret is returned only once.
    Create {
        franchise_id: String,
        #[command(flatten)]
        fields: ServiceKeyCreateFields,
    },
    /// Revoke a franchise service key.
    Revoke {
        franchise_id: String,
        key_id: String,
    },
}

#[derive(Debug, Args)]
pub struct FranchiseManagedOrgArgs {
    #[command(subcommand)]
    pub command: FranchiseManagedOrgCommand,
}

#[derive(Debug, Subcommand)]
pub enum FranchiseManagedOrgCommand {
    /// List organizations linked to a franchise.
    List { franchise_id: String },
    /// Link an active organization to a franchise.
    Link {
        franchise_id: String,
        organization_id: String,
    },
}

#[derive(Debug, Args)]
pub struct OrganizationServiceKeyArgs {
    #[command(subcommand)]
    pub command: OrganizationServiceKeyCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationServiceKeyCommand {
    /// List organization service key metadata (never secrets).
    List { organization_id: String },
    /// Create an organization service key; its secret is returned only once.
    Create {
        organization_id: String,
        #[command(flatten)]
        fields: ServiceKeyCreateFields,
    },
    /// Revoke an organization service key.
    Revoke {
        organization_id: String,
        key_id: String,
    },
}

#[derive(Debug, Args)]
pub struct ServiceKeyCreateFields {
    #[arg(long)]
    pub name: String,
    /// Scope granted to the service key; repeat --scope for multiple scopes.
    #[arg(
        long = "scope",
        value_name = "SCOPE",
        required = true,
        value_enum,
        value_delimiter = ','
    )]
    pub scopes: Vec<ServiceKeyScope>,
    /// ISO-8601 expiration timestamp with timezone (for example 2027-01-01T00:00:00Z).
    #[arg(long, conflicts_with = "expires_in_days")]
    pub expires_at: Option<String>,
    /// Relative expiration in days (1 to 3650).
    #[arg(long, conflicts_with = "expires_at")]
    pub expires_in_days: Option<u32>,
    /// New file to create, or '-' to explicitly print the secret to stdout.
    #[arg(long, value_name = "NEW_FILE_OR_DASH")]
    pub secret_output: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ServiceKeyScope {
    #[value(name = "organizations:write")]
    OrganizationsWrite,
    #[value(name = "billing:read")]
    BillingRead,
    #[value(name = "deployments:read")]
    DeploymentsRead,
    #[value(name = "deployments:write")]
    DeploymentsWrite,
}

impl ServiceKeyScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrganizationsWrite => "organizations:write",
            Self::BillingRead => "billing:read",
            Self::DeploymentsRead => "deployments:read",
            Self::DeploymentsWrite => "deployments:write",
        }
    }
}

#[derive(Debug, Args)]
pub struct OrganizationDeploymentArgs {
    #[command(subcommand)]
    pub command: OrganizationDeploymentCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationDeploymentCommand {
    /// List instance deployments for an organization.
    List {
        organization_id: String,
        /// Maximum number of deployments to return (1 to 100).
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Show one instance deployment.
    Show {
        organization_id: String,
        deployment_id: String,
    },
    /// Create an instance deployment; one-time bootstrap artifacts require --secret-output.
    Create {
        organization_id: String,
        #[command(flatten)]
        fields: Box<DeploymentCreateFields>,
    },
    /// Cancel a non-terminal instance deployment.
    Cancel {
        organization_id: String,
        deployment_id: String,
    },
    /// Dispatch an awaiting_host SSH deployment to the external runner.
    Dispatch {
        organization_id: String,
        deployment_id: String,
        /// File containing a PKCS#8 PEM private key, or '-' to read it from stdin.
        #[arg(long, value_name = "FILE_OR_DASH")]
        ephemeral_private_key_file: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct DeploymentCreateFields {
    #[arg(long, value_enum)]
    pub product: DeploymentProduct,
    #[arg(long, value_enum, default_value_t = DeploymentMode::Bootstrap)]
    pub mode: DeploymentMode,
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub brand: Option<String>,
    #[arg(long)]
    pub public_origin: Option<String>,
    /// Provision an Auth Client (d6e and signkit only; defaults to true on server).
    #[arg(long)]
    pub provision_auth_client: Option<bool>,
    /// Read an optional Bots enrollment token (d6et_...) from a file, or '-' for stdin.
    #[arg(long, value_name = "FILE_OR_DASH")]
    pub bots_enrollment_token_file: Option<String>,
    /// Target SSH host (required when mode is ssh).
    #[arg(long)]
    pub ssh_host: Option<String>,
    /// Target SSH port (1 to 65535; defaults to 22).
    #[arg(long)]
    pub ssh_port: Option<u16>,
    /// Target SSH username (required when mode is ssh).
    #[arg(long)]
    pub ssh_username: Option<String>,
    /// Expected SHA256:... SSH host key fingerprint.
    #[arg(long)]
    pub ssh_host_key_fingerprint: Option<String>,
    /// Existing OpenSSH ssh-ed25519 public key.
    #[arg(long)]
    pub ssh_public_key: Option<String>,
    /// New file to create, or '-' to explicitly print one-time deployment artifacts to stdout.
    #[arg(long, value_name = "NEW_FILE_OR_DASH")]
    pub secret_output: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum DeploymentProduct {
    Bots,
    D6e,
    Signkit,
}

impl DeploymentProduct {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bots => "bots",
            Self::D6e => "d6e",
            Self::Signkit => "signkit",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum DeploymentMode {
    Bootstrap,
    Ssh,
}

impl DeploymentMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Ssh => "ssh",
        }
    }
}

#[derive(Debug, Args)]
pub struct OrganizationBillingArgs {
    #[command(subcommand)]
    pub command: OrganizationBillingCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationBillingCommand {
    /// Show an organization's monthly billing summary.
    Show {
        organization_id: String,
        /// Billing month in YYYY-MM format (defaults to current JST month on server).
        #[arg(long)]
        period: Option<String>,
    },
    /// Show or update organization billing settings.
    Settings(Box<OrganizationBillingSettingsArgs>),
}

#[derive(Debug, Args)]
pub struct OrganizationBillingSettingsArgs {
    #[command(subcommand)]
    pub command: OrganizationBillingSettingsCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrganizationBillingSettingsCommand {
    /// Show organization billing settings.
    Show { organization_id: String },
    /// Update specified organization billing settings.
    Update {
        organization_id: String,
        #[arg(long)]
        bots_overage_enabled: Option<bool>,
        #[arg(long, conflicts_with = "clear_bots_user_limit_micros")]
        bots_user_limit_micros: Option<String>,
        #[arg(long)]
        clear_bots_user_limit_micros: bool,
        #[arg(long)]
        ai_overage_enabled: Option<bool>,
        #[arg(long, conflicts_with = "clear_ai_monthly_limit_micros")]
        ai_monthly_limit_micros: Option<String>,
        #[arg(long)]
        clear_ai_monthly_limit_micros: bool,
    },
}
