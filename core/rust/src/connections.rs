//! Local-first connection and model catalog metadata.
//!
//! The repository stores endpoint metadata and opaque secret references only.
//! Credential values belong to a platform secret-store adapter and never cross
//! this persistence boundary.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::net::IpAddr;
use std::path::Path;

const MAX_CONNECTION_ID_BYTES: usize = 128;
const MAX_PROVIDER_KIND_BYTES: usize = 64;
const MAX_PROTOCOL_BYTES: usize = 64;
const MAX_ENDPOINT_BYTES: usize = 2048;
const MAX_SECRET_REF_BYTES: usize = 512;
const MAX_MODEL_ID_BYTES: usize = 256;
const MAX_CAPABILITY_BYTES: usize = 128;
const MAX_CAPABILITIES: usize = 64;
const MAX_GRANT_ID_BYTES: usize = 128;
const MAX_DATA_CLASS_BYTES: usize = 128;
const MAX_OPERATION_BYTES: usize = 128;
const MAX_POOL_GROUP_BYTES: usize = 128;
const MAX_SESSION_ID_BYTES: usize = 128;
pub const MAX_CHECKPOINT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CHECKPOINT_COUNT: usize = 128;
pub const BACKOFF_GENERIC_MS: u64 = 15 * 60 * 1000;
pub const BACKOFF_ROTATED_TOKEN_MS: u64 = 60 * 60 * 1000;

#[derive(Debug)]
pub enum ConnectionRepositoryError {
    Sqlite(rusqlite::Error),
    InvalidInput(&'static str),
    Conflict(&'static str),
    NotFound,
    PermissionDenied,
    RegulatoryBlocked(&'static str),
    BudgetExceeded(&'static str),
    AccountBindingUnavailable(&'static str),
}

impl From<rusqlite::Error> for ConnectionRepositoryError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionProtocolDiscriminator {
    Acp,
    Utcp,
    Mcp,
    LlmHttp,
    BeyondInternet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DualModeAuthPolicy {
    ModeAInteractiveOnly,
    ModeBAutonomousAllowed,
}

impl DualModeAuthPolicy {
    pub fn classify(auth_mode: &str, protocol: &str) -> Self {
        let auth_norm = auth_mode.trim().to_ascii_lowercase();
        let proto_is_acp = classify_connection_protocol(protocol)
            .is_ok_and(|kind| kind == ConnectionProtocolDiscriminator::Acp);
        if proto_is_acp
            || matches!(
                auth_norm.as_str(),
                "cli_delegated" | "oauth_personal" | "oauth-personal" | "consumer_oauth"
            )
        {
            Self::ModeAInteractiveOnly
        } else {
            Self::ModeBAutonomousAllowed
        }
    }
}

pub fn classify_connection_protocol(
    protocol: &str,
) -> Result<ConnectionProtocolDiscriminator, ConnectionRepositoryError> {
    let trimmed = protocol.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PROTOCOL_BYTES
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(ConnectionRepositoryError::InvalidInput("invalid protocol"));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "acp" | "acp-v1" | "acp-v2" | "acp-stdio" => Ok(ConnectionProtocolDiscriminator::Acp),
        "utcp" | "utcp-v1" | "utcp-http" | "utcp-cli" | "utcp-text" | "utcp-mcp" => {
            Ok(ConnectionProtocolDiscriminator::Utcp)
        }
        "mcp" | "mcp-stdio" | "mcp-http" => Ok(ConnectionProtocolDiscriminator::Mcp),
        "chat-completions"
        | "openai-responses"
        | "xai-responses"
        | "anthropic-messages"
        | "gemini-generate-content"
        | "responses"
        | "messages"
        | "ollama" => Ok(ConnectionProtocolDiscriminator::LlmHttp),
        "aegis-aip2-bin"
        | "aegis-aip2-noise-xx"
        | "ax25-clear"
        | "soapy-ipc"
        | "at-pdu"
        | "dtn"
        | "lora"
        | "rfcomm"
        | "ble"
        | "rns"
        | "sms"
        | "serial"
        | "sdr"
        | "sbd"
        | "coap+nbiot" => Ok(ConnectionProtocolDiscriminator::BeyondInternet),
        _ => Err(ConnectionRepositoryError::InvalidInput("invalid protocol")),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionRecord {
    pub connection_id: String,
    pub provider_kind: String,
    pub endpoint: String,
    pub protocol: String,
    pub secret_ref: Option<String>,
    pub enabled: bool,
    pub revision: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelDescriptorRecord {
    pub connection_id: String,
    pub model_id: String,
    pub family: Option<String>,
    pub capabilities: Vec<String>,
    pub context_limit: Option<u64>,
    pub output_limit: Option<u64>,
    pub source: String,
    pub revision: u64,
    pub observed_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressGrantRecord {
    pub grant_id: String,
    pub workspace_id: String,
    pub owner_id: String,
    pub connection_id: String,
    pub connection_revision: u64,
    pub data_class: String,
    pub operation: String,
    pub expires_at_ms: Option<u64>,
    pub revision: u64,
    pub updated_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingMode {
    PinnedIk,
    PairingXx,
}

impl PairingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PinnedIk => "PINNED_IK",
            Self::PairingXx => "PAIRING_XX",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ConnectionRepositoryError> {
        match value {
            "PINNED_IK" => Ok(Self::PinnedIk),
            "PAIRING_XX" => Ok(Self::PairingXx),
            _ => Err(ConnectionRepositoryError::InvalidInput(
                "invalid pairing_mode",
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportLinkPolicyInput {
    pub connection_id: String,
    pub transport_class: String,
    pub peer_static_pubkey_hex: String,
    pub pairing_mode: PairingMode,
    pub pairing_expires_at_ms: Option<u64>,
    pub regulatory_domain: String,
    pub mtu_bytes: u32,
    pub max_tx_power_dbm: i32,
    pub duty_cycle_ppm: u32,
    pub dwell_time_ms_cap: u32,
    pub tariff_cap_minor_units: Option<u64>,
    pub allowed_wire_classes: Vec<String>,
    pub band_freq_khz: u32,
    pub tier2_declaration_id: Option<String>,
    pub allow_unencrypted_amateur: bool,
    pub coax_interlock_confirmed: bool,
    pub expected_connection_revision: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportLinkPolicyRecord {
    pub connection_id: String,
    pub connection_revision: u64,
    pub transport_class: String,
    pub peer_static_pubkey_hex: String,
    pub pairing_mode: PairingMode,
    pub pairing_expires_at_ms: Option<u64>,
    pub regulatory_domain: String,
    pub mtu_bytes: u32,
    pub max_tx_power_dbm: i32,
    pub duty_cycle_ppm: u32,
    pub dwell_time_ms_cap: u32,
    pub tariff_cap_minor_units: Option<u64>,
    pub allowed_wire_classes: Vec<String>,
    pub band_freq_khz: u32,
    pub tier2_declaration_id: Option<String>,
    pub allow_unencrypted_amateur: bool,
    pub coax_interlock_confirmed: bool,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionPoolMetadata {
    pub connection_id: String,
    pub auth_mode: String,
    pub pool_group: String,
    pub priority: i64,
    pub token_generation: u64,
    pub health_state: String,
    pub expires_at_ms: Option<u64>,
    pub cooldown_until_ms: Option<u64>,
    pub failure_tier: Option<String>,
    pub egress_proxy_url: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionAffinityRecord {
    pub session_id: String,
    pub pool_group: String,
    pub connection_id: String,
    pub token_generation: u64,
    pub checkpoint_bytes: usize,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportTxRequest {
    pub workspace_id: String,
    pub owner_id: String,
    pub connection_id: String,
    pub destination_endpoint: String,
    pub peer_static_pubkey_hex: String,
    pub expected_connection_revision: u64,
    pub data_class: String,
    pub operation: String,
    pub airtime_ms: u64,
    pub freq_khz: u32,
    pub sf: u8,
    pub bw_khz: u32,
    pub tx_power_dbm: i32,
    pub encrypted: bool,
    pub cost_minor_units: u64,
    pub message_units: u32,
    pub now_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportTxReceipt {
    pub connection_id: String,
    pub connection_revision: u64,
    pub data_class: String,
    pub subband_key: String,
    pub remaining_airtime_ms: Option<u64>,
    pub remaining_tariff_minor_units: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionAffinityResolution {
    Bound {
        connection_id: String,
        token_generation: u64,
    },
    PortableFailover {
        previous_connection_id: String,
        connection_id: String,
        token_generation: u64,
        checkpoint_bytes: usize,
    },
    AccountBindingUnavailable {
        status_code: u16,
        reason: &'static str,
    },
}

type EgressCheckRow = (i64, i64, Option<i64>, Option<i64>, i64, String);

pub struct ConnectionRepository {
    connection: Connection,
}

impl ConnectionRepository {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConnectionRepositoryError> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS provider_connections (
                 connection_id TEXT PRIMARY KEY NOT NULL,
                 provider_kind TEXT NOT NULL,
                 endpoint TEXT NOT NULL,
                 protocol TEXT NOT NULL,
                 secret_ref TEXT,
                 enabled INTEGER NOT NULL,
                 revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS model_descriptors (
                 connection_id TEXT NOT NULL,
                 model_id TEXT NOT NULL,
                 family TEXT,
                 capabilities_json TEXT NOT NULL,
                 context_limit INTEGER,
                 output_limit INTEGER,
                 source TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (connection_id, model_id),
                 FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
             );
             CREATE INDEX IF NOT EXISTS model_descriptors_connection_idx
                 ON model_descriptors(connection_id, model_id);",
        )?;
        let (table_exists, has_workspace_id) = {
            let mut stmt = connection.prepare("PRAGMA table_info(connection_egress_grants)")?;
            let mut rows = stmt.query([])?;
            let mut exists = false;
            let mut found_ws = false;
            while let Some(row) = rows.next()? {
                exists = true;
                let name: String = row.get(1)?;
                if name == "workspace_id" {
                    found_ws = true;
                }
            }
            (exists, found_ws)
        };
        if !table_exists {
            connection.execute_batch(
                "CREATE TABLE connection_egress_grants (
                     grant_id TEXT PRIMARY KEY NOT NULL,
                     workspace_id TEXT NOT NULL DEFAULT 'default',
                     owner_id TEXT NOT NULL DEFAULT 'local-profile',
                     connection_id TEXT NOT NULL,
                     connection_revision INTEGER NOT NULL,
                     data_class TEXT NOT NULL,
                     operation TEXT NOT NULL,
                     expires_at_ms INTEGER,
                     revision INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL,
                     revoked_at_ms INTEGER,
                     UNIQUE(workspace_id, owner_id, connection_id, data_class, operation),
                     FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
                 );
                 CREATE INDEX IF NOT EXISTS connection_egress_grants_lookup_idx
                     ON connection_egress_grants(workspace_id, owner_id, connection_id, data_class, operation);",
            )?;
        } else if !has_workspace_id {
            connection.execute_batch(
                "ALTER TABLE connection_egress_grants RENAME TO connection_egress_grants_old;
                 DROP INDEX IF EXISTS connection_egress_grants_lookup_idx;
                 CREATE TABLE connection_egress_grants (
                     grant_id TEXT PRIMARY KEY NOT NULL,
                     workspace_id TEXT NOT NULL DEFAULT 'default',
                     owner_id TEXT NOT NULL DEFAULT 'local-profile',
                     connection_id TEXT NOT NULL,
                     connection_revision INTEGER NOT NULL,
                     data_class TEXT NOT NULL,
                     operation TEXT NOT NULL,
                     expires_at_ms INTEGER,
                     revision INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL,
                     revoked_at_ms INTEGER,
                     UNIQUE(workspace_id, owner_id, connection_id, data_class, operation),
                     FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
                 );
                 INSERT INTO connection_egress_grants
                     (grant_id, workspace_id, owner_id, connection_id, connection_revision,
                      data_class, operation, expires_at_ms, revision, updated_at_ms, revoked_at_ms)
                 SELECT
                     grant_id, 'default', 'local-profile', connection_id, connection_revision,
                      data_class, operation, expires_at_ms, revision, updated_at_ms, revoked_at_ms
                 FROM connection_egress_grants_old;
                 DROP TABLE connection_egress_grants_old;
                 CREATE INDEX IF NOT EXISTS connection_egress_grants_lookup_idx
                     ON connection_egress_grants(workspace_id, owner_id, connection_id, data_class, operation);",
            )?;
        } else {
            connection.execute_batch(
                "CREATE INDEX IF NOT EXISTS connection_egress_grants_lookup_idx
                     ON connection_egress_grants(workspace_id, owner_id, connection_id, data_class, operation);",
            )?;
        }
        ensure_transport_policy_schema(&connection)?;
        ensure_provider_connection_pool_columns(&connection)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS session_affinity (
                 session_id TEXT PRIMARY KEY NOT NULL,
                 pool_group TEXT NOT NULL,
                 connection_id TEXT NOT NULL,
                 token_generation INTEGER NOT NULL,
                 continuation_checkpoint BLOB,
                 checkpoint_bytes INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL,
                 FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
             );
             CREATE INDEX IF NOT EXISTS session_affinity_pool_idx
                 ON session_affinity(pool_group, connection_id);
             CREATE INDEX IF NOT EXISTS provider_connections_pool_idx
                 ON provider_connections(pool_group, enabled, priority, connection_id);",
        )?;
        Ok(Self { connection })
    }

    pub fn upsert_connection(
        &mut self,
        connection_id: &str,
        provider_kind: &str,
        endpoint: &str,
        protocol: &str,
        secret_ref: Option<&str>,
        enabled: bool,
        expected_revision: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<ConnectionRecord, ConnectionRepositoryError> {
        validate_connection(
            connection_id,
            provider_kind,
            endpoint,
            protocol,
            secret_ref,
            updated_at_ms,
        )?;
        let transaction = self.connection.transaction()?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(expected) = expected_revision {
            if current.and_then(|value| u64::try_from(value).ok()) != Some(expected) {
                return Err(ConnectionRepositoryError::Conflict(
                    "connection revision conflict",
                ));
            }
        } else if current.is_some() {
            return Err(ConnectionRepositoryError::Conflict(
                "existing connection requires expected_revision",
            ));
        }
        let revision = current
            .map(parse_u64)
            .transpose()?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ConnectionRepositoryError::Conflict(
                "connection revision overflow",
            ))?;
        transaction.execute(
            "INSERT INTO provider_connections
                (connection_id, provider_kind, endpoint, protocol, secret_ref, enabled, revision, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(connection_id) DO UPDATE SET
                 provider_kind = excluded.provider_kind,
                 endpoint = excluded.endpoint,
                 protocol = excluded.protocol,
                 secret_ref = excluded.secret_ref,
                 enabled = excluded.enabled,
                 revision = excluded.revision,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                connection_id,
                provider_kind,
                endpoint,
                protocol,
                secret_ref,
                enabled,
                i64::try_from(revision).map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(updated_at_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
            ],
        )?;
        transaction.commit()?;
        Ok(ConnectionRecord {
            connection_id: connection_id.to_string(),
            provider_kind: provider_kind.to_string(),
            endpoint: endpoint.to_string(),
            protocol: protocol.to_string(),
            secret_ref: secret_ref.map(str::to_string),
            enabled,
            revision,
            updated_at_ms,
        })
    }

    pub fn revoke_connection(
        &mut self,
        connection_id: &str,
        expected_revision: u64,
        updated_at_ms: u64,
    ) -> Result<ConnectionRecord, ConnectionRepositoryError> {
        let current = self
            .get_connection(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        if current.revision != expected_revision {
            return Err(ConnectionRepositoryError::Conflict(
                "connection revision conflict",
            ));
        }
        self.upsert_connection(
            &current.connection_id,
            &current.provider_kind,
            &current.endpoint,
            &current.protocol,
            current.secret_ref.as_deref(),
            false,
            Some(expected_revision),
            updated_at_ms,
        )
    }

    pub fn get_connection(
        &self,
        connection_id: &str,
    ) -> Result<Option<ConnectionRecord>, ConnectionRepositoryError> {
        let record = self
            .connection
            .query_row(
                "SELECT connection_id, provider_kind, endpoint, protocol, secret_ref, enabled, revision, updated_at_ms
                 FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                row_to_connection,
            )
            .optional()?;
        Ok(record)
    }

    pub fn list_connections(&self) -> Result<Vec<ConnectionRecord>, ConnectionRepositoryError> {
        let mut statement = self.connection.prepare(
            "SELECT connection_id, provider_kind, endpoint, protocol, secret_ref, enabled, revision, updated_at_ms
             FROM provider_connections ORDER BY connection_id",
        )?;
        let rows = statement.query_map([], row_to_connection)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn upsert_model(
        &mut self,
        connection_id: &str,
        model_id: &str,
        family: Option<&str>,
        capabilities: &[String],
        context_limit: Option<u64>,
        output_limit: Option<u64>,
        source: &str,
        expected_revision: Option<u64>,
        observed_at_ms: u64,
    ) -> Result<ModelDescriptorRecord, ConnectionRepositoryError> {
        validate_model(
            connection_id,
            model_id,
            family,
            capabilities,
            context_limit,
            output_limit,
            source,
            observed_at_ms,
        )?;
        if self.get_connection(connection_id)?.is_none() {
            return Err(ConnectionRepositoryError::NotFound);
        }
        let capabilities = canonical_capabilities(capabilities)?;
        let capabilities_json = serde_json::to_string(&capabilities).map_err(|_| {
            ConnectionRepositoryError::InvalidInput("capabilities serialization failed")
        })?;
        let transaction = self.connection.transaction()?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM model_descriptors WHERE connection_id = ?1 AND model_id = ?2",
                params![connection_id, model_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(expected) = expected_revision {
            if current.and_then(|value| u64::try_from(value).ok()) != Some(expected) {
                return Err(ConnectionRepositoryError::Conflict(
                    "model revision conflict",
                ));
            }
        } else if current.is_some() {
            return Err(ConnectionRepositoryError::Conflict(
                "existing model requires expected_revision",
            ));
        }
        let revision = current
            .map(parse_u64)
            .transpose()?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ConnectionRepositoryError::Conflict(
                "model revision overflow",
            ))?;
        transaction.execute(
            "INSERT INTO model_descriptors
                (connection_id, model_id, family, capabilities_json, context_limit, output_limit, source, revision, observed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(connection_id, model_id) DO UPDATE SET
                 family = excluded.family,
                 capabilities_json = excluded.capabilities_json,
                 context_limit = excluded.context_limit,
                 output_limit = excluded.output_limit,
                 source = excluded.source,
                 revision = excluded.revision,
                 observed_at_ms = excluded.observed_at_ms",
            params![
                connection_id,
                model_id,
                family,
                capabilities_json,
                context_limit
                    .map(|value| {
                        i64::try_from(value).map_err(|_| {
                            ConnectionRepositoryError::InvalidInput("context_limit out of range")
                        })
                    })
                    .transpose()?,
                output_limit
                    .map(|value| {
                        i64::try_from(value).map_err(|_| {
                            ConnectionRepositoryError::InvalidInput("output_limit out of range")
                        })
                    })
                    .transpose()?,
                source,
                i64::try_from(revision).map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(observed_at_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
            ],
        )?;
        transaction.commit()?;
        Ok(ModelDescriptorRecord {
            connection_id: connection_id.to_string(),
            model_id: model_id.to_string(),
            family: family.map(str::to_string),
            capabilities,
            context_limit,
            output_limit,
            source: source.to_string(),
            revision,
            observed_at_ms,
        })
    }

    pub fn list_models(
        &self,
        connection_id: &str,
    ) -> Result<Vec<ModelDescriptorRecord>, ConnectionRepositoryError> {
        let mut statement = self.connection.prepare(
            "SELECT connection_id, model_id, family, capabilities_json, context_limit, output_limit, source, revision, observed_at_ms
             FROM model_descriptors WHERE connection_id = ?1 ORDER BY model_id",
        )?;
        let rows = statement.query_map(params![connection_id], row_to_model)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn remove_model(
        &mut self,
        connection_id: &str,
        model_id: &str,
        expected_revision: u64,
    ) -> Result<bool, ConnectionRepositoryError> {
        if connection_id.trim().is_empty()
            || model_id.trim().is_empty()
            || model_id.len() > MAX_MODEL_ID_BYTES
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid model descriptor identifier",
            ));
        }
        let transaction = self.connection.transaction()?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM model_descriptors
                 WHERE connection_id = ?1 AND model_id = ?2",
                params![connection_id, model_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(current) = current else {
            return Ok(false);
        };
        if u64::try_from(current).ok() != Some(expected_revision) {
            return Err(ConnectionRepositoryError::Conflict(
                "model revision conflict",
            ));
        }
        transaction.execute(
            "DELETE FROM model_descriptors
             WHERE connection_id = ?1 AND model_id = ?2 AND revision = ?3",
            params![connection_id, model_id, current],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn grant_egress(
        &mut self,
        workspace_id: &str,
        owner_id: &str,
        grant_id: &str,
        connection_id: &str,
        data_class: &str,
        operation: &str,
        expires_at_ms: Option<u64>,
        expected_revision: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<EgressGrantRecord, ConnectionRepositoryError> {
        validate_egress(
            workspace_id,
            owner_id,
            grant_id,
            connection_id,
            data_class,
            operation,
            expires_at_ms,
            updated_at_ms,
        )?;
        if expires_at_ms.is_some_and(|expires| expires <= updated_at_ms) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "grant expiry must be in the future",
            ));
        }
        let transaction = self.connection.transaction()?;
        let (connection_revision, enabled): (i64, i64) = transaction
            .query_row(
                "SELECT revision, enabled FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        if enabled != 1 {
            return Err(ConnectionRepositoryError::Conflict(
                "cannot grant a disabled connection",
            ));
        }
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM connection_egress_grants
                 WHERE workspace_id = ?1 AND owner_id = ?2 AND connection_id = ?3 AND data_class = ?4 AND operation = ?5",
                params![workspace_id, owner_id, connection_id, data_class, operation],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(expected) = expected_revision {
            if current.and_then(|value| u64::try_from(value).ok()) != Some(expected) {
                return Err(ConnectionRepositoryError::Conflict(
                    "egress grant revision conflict",
                ));
            }
        } else if current.is_some() {
            return Err(ConnectionRepositoryError::Conflict(
                "existing egress grant requires expected_revision",
            ));
        }
        let revision = current
            .map(parse_u64)
            .transpose()?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ConnectionRepositoryError::Conflict(
                "egress grant revision overflow",
            ))?;
        transaction.execute(
            "INSERT INTO connection_egress_grants
                (grant_id, workspace_id, owner_id, connection_id, connection_revision, data_class, operation,
                 expires_at_ms, revision, updated_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
             ON CONFLICT(workspace_id, owner_id, connection_id, data_class, operation) DO UPDATE SET
                 grant_id = excluded.grant_id,
                 connection_revision = excluded.connection_revision,
                 expires_at_ms = excluded.expires_at_ms,
                 revision = excluded.revision,
                 updated_at_ms = excluded.updated_at_ms,
                 revoked_at_ms = NULL",
            params![
                grant_id,
                workspace_id,
                owner_id,
                connection_id,
                connection_revision,
                data_class,
                operation,
                expires_at_ms
                    .map(|value| {
                        i64::try_from(value).map_err(|_| {
                            ConnectionRepositoryError::InvalidInput("grant expiry out of range")
                        })
                    })
                    .transpose()?,
                i64::try_from(revision)
                    .map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(updated_at_ms).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("timestamp out of range")
                })?,
            ],
        )?;
        transaction.commit()?;
        self.get_egress_grant(workspace_id, owner_id, connection_id, data_class, operation)?
            .ok_or(ConnectionRepositoryError::NotFound)
    }

    pub fn get_egress_grant(
        &self,
        workspace_id: &str,
        owner_id: &str,
        connection_id: &str,
        data_class: &str,
        operation: &str,
    ) -> Result<Option<EgressGrantRecord>, ConnectionRepositoryError> {
        self.connection
            .query_row(
                "SELECT grant_id, workspace_id, owner_id, connection_id, connection_revision, data_class, operation,
                        expires_at_ms, revision, updated_at_ms, revoked_at_ms
                 FROM connection_egress_grants
                 WHERE workspace_id = ?1 AND owner_id = ?2 AND connection_id = ?3 AND data_class = ?4 AND operation = ?5",
                params![workspace_id, owner_id, connection_id, data_class, operation],
                row_to_egress_grant,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn revoke_egress(
        &mut self,
        workspace_id: &str,
        owner_id: &str,
        grant_id: &str,
        expected_revision: u64,
        revoked_at_ms: u64,
    ) -> Result<EgressGrantRecord, ConnectionRepositoryError> {
        if workspace_id.trim().is_empty()
            || owner_id.trim().is_empty()
            || grant_id.trim().is_empty()
            || grant_id.len() > MAX_GRANT_ID_BYTES
            || revoked_at_ms == 0
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid egress revocation",
            ));
        }
        let transaction = self.connection.transaction()?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM connection_egress_grants WHERE workspace_id = ?1 AND owner_id = ?2 AND grant_id = ?3",
                params![workspace_id, owner_id, grant_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(current) = current else {
            return Err(ConnectionRepositoryError::NotFound);
        };
        if u64::try_from(current).ok() != Some(expected_revision) {
            return Err(ConnectionRepositoryError::Conflict(
                "egress grant revision conflict",
            ));
        }
        let next_revision =
            expected_revision
                .checked_add(1)
                .ok_or(ConnectionRepositoryError::Conflict(
                    "egress grant revision overflow",
                ))?;
        transaction.execute(
            "UPDATE connection_egress_grants
             SET revision = ?1, revoked_at_ms = ?2, updated_at_ms = ?2
             WHERE workspace_id = ?3 AND owner_id = ?4 AND grant_id = ?5 AND revision = ?6",
            params![
                i64::try_from(next_revision)
                    .map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(revoked_at_ms).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("timestamp out of range")
                })?,
                workspace_id,
                owner_id,
                grant_id,
                i64::try_from(expected_revision)
                    .map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
            ],
        )?;
        transaction.commit()?;
        self.connection
            .query_row(
                "SELECT grant_id, workspace_id, owner_id, connection_id, connection_revision, data_class, operation,
                        expires_at_ms, revision, updated_at_ms, revoked_at_ms
                 FROM connection_egress_grants WHERE workspace_id = ?1 AND owner_id = ?2 AND grant_id = ?3",
                params![workspace_id, owner_id, grant_id],
                row_to_egress_grant,
            )
            .map_err(Into::into)
    }

    pub fn egress_allowed(
        &self,
        workspace_id: &str,
        owner_id: &str,
        connection_id: &str,
        data_class: &str,
        operation: &str,
        now_ms: u64,
    ) -> Result<bool, ConnectionRepositoryError> {
        egress_allowed_on_conn(
            &self.connection,
            workspace_id,
            owner_id,
            connection_id,
            data_class,
            operation,
            now_ms,
        )
    }

    pub fn update_connection_pool_meta(
        &mut self,
        connection_id: &str,
        auth_mode: &str,
        pool_group: &str,
        priority: i64,
        health_state: &str,
        egress_proxy_url: Option<&str>,
        updated_at_ms: u64,
    ) -> Result<ConnectionPoolMetadata, ConnectionRepositoryError> {
        if connection_id.trim().is_empty()
            || connection_id.len() > MAX_CONNECTION_ID_BYTES
            || pool_group.trim().is_empty()
            || pool_group.len() > MAX_POOL_GROUP_BYTES
            || updated_at_ms == 0
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid pool metadata parameters",
            ));
        }
        if !matches!(
            auth_mode,
            "api_key"
                | "oauth2_pkce_loopback"
                | "oauth2_device_code"
                | "cloud_adc_iam"
                | "cli_delegated"
                | "loopback_bridge"
        ) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "unsupported auth_mode",
            ));
        }
        if !matches!(
            health_state,
            "active"
                | "degraded"
                | "rate_limited"
                | "cooldown"
                | "reauth_required"
                | "paused"
                | "revoked"
        ) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "unsupported health_state",
            ));
        }
        if let Some(proxy_url) = egress_proxy_url {
            validate_egress_proxy_url(proxy_url)?;
        }
        let changed = self.connection.execute(
            "UPDATE provider_connections
             SET auth_mode = ?1,
                 pool_group = ?2,
                 priority = ?3,
                 health_state = ?4,
                 egress_proxy_url = ?5,
                 updated_at_ms = ?6
             WHERE connection_id = ?7",
            params![
                auth_mode,
                pool_group,
                priority,
                health_state,
                egress_proxy_url,
                i64::try_from(updated_at_ms).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("timestamp out of range")
                })?,
                connection_id,
            ],
        )?;
        if changed == 0 {
            return Err(ConnectionRepositoryError::NotFound);
        }
        self.get_connection_pool_meta(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)
    }

    pub fn get_connection_pool_meta(
        &self,
        connection_id: &str,
    ) -> Result<Option<ConnectionPoolMetadata>, ConnectionRepositoryError> {
        self.connection
            .query_row(
                "SELECT connection_id, auth_mode, pool_group, priority, token_generation,
                        health_state, expires_at_ms, cooldown_until_ms, failure_tier, egress_proxy_url
                 FROM provider_connections
                 WHERE connection_id = ?1",
                params![connection_id],
                row_to_pool_meta,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Monotonic CAS supersession fence for rotating OAuth refresh tokens.
    /// Rejects stale writers with `Conflict` so callers absorb the newer persisted token.
    pub fn advance_token_generation(
        &mut self,
        connection_id: &str,
        expected_generation: u64,
        new_expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<u64, ConnectionRepositoryError> {
        if connection_id.trim().is_empty() || now_ms == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid token generation update",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT token_generation FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(cur_raw) = current else {
            return Err(ConnectionRepositoryError::NotFound);
        };
        let cur_gen = parse_u64(cur_raw)?;
        if cur_gen != expected_generation {
            return Err(ConnectionRepositoryError::Conflict(
                "stale token_generation; absorb newer token before rotating",
            ));
        }
        let next_gen = cur_gen
            .checked_add(1)
            .ok_or(ConnectionRepositoryError::Conflict(
                "token_generation overflow",
            ))?;
        let exp_sql = new_expires_at_ms
            .map(|v| {
                i64::try_from(v).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("expires_at_ms out of range")
                })
            })
            .transpose()?;
        let now_sql = i64::try_from(now_ms)
            .map_err(|_| ConnectionRepositoryError::InvalidInput("now_ms out of range"))?;
        let next_sql = i64::try_from(next_gen)
            .map_err(|_| ConnectionRepositoryError::Conflict("token_generation out of range"))?;
        let updated = tx.execute(
            "UPDATE provider_connections
             SET token_generation = ?1,
                 expires_at_ms = ?2,
                 health_state = 'active',
                 cooldown_until_ms = NULL,
                 failure_tier = NULL,
                 updated_at_ms = ?3
             WHERE connection_id = ?4 AND token_generation = ?5",
            params![next_sql, exp_sql, now_sql, connection_id, cur_raw],
        )?;
        if updated != 1 {
            return Err(ConnectionRepositoryError::Conflict(
                "concurrent token_generation update",
            ));
        }
        tx.commit()?;
        Ok(next_gen)
    }

    /// Persist cross-process refresh backoff (`>=15m` generic, `>=60m` rotated/invalid_grant).
    pub fn record_refresh_backoff(
        &mut self,
        connection_id: &str,
        failure_tier: &str,
        now_ms: u64,
        override_cooldown_ms: Option<u64>,
    ) -> Result<u64, ConnectionRepositoryError> {
        if connection_id.trim().is_empty() || now_ms == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid backoff update",
            ));
        }
        let min_window = match failure_tier {
            "rotated_token" | "invalid_grant" => BACKOFF_ROTATED_TOKEN_MS,
            "generic" | "rate_limited" | "transient" => BACKOFF_GENERIC_MS,
            _ => {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "unsupported failure_tier",
                ));
            }
        };
        let window_ms = override_cooldown_ms.unwrap_or(min_window).max(min_window);
        let cooldown_until_ms = now_ms.saturating_add(window_ms);
        let changed = self.connection.execute(
            "UPDATE provider_connections
             SET health_state = 'cooldown',
                 cooldown_until_ms = ?1,
                 failure_tier = ?2,
                 updated_at_ms = ?3
             WHERE connection_id = ?4",
            params![
                i64::try_from(cooldown_until_ms).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("cooldown out of range")
                })?,
                failure_tier,
                i64::try_from(now_ms).map_err(|_| ConnectionRepositoryError::InvalidInput(
                    "timestamp out of range"
                ))?,
                connection_id,
            ],
        )?;
        if changed == 0 {
            return Err(ConnectionRepositoryError::NotFound);
        }
        Ok(cooldown_until_ms)
    }

    /// Select highest-priority eligible connection in `pool_group` (lowest `priority` wins).
    pub fn select_pool_connection(
        &self,
        pool_group: &str,
        now_ms: u64,
    ) -> Result<Option<ConnectionPoolMetadata>, ConnectionRepositoryError> {
        if pool_group.trim().is_empty() || now_ms == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid pool selection query",
            ));
        }
        let now_sql = i64::try_from(now_ms)
            .map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?;
        self.connection
            .query_row(
                "SELECT connection_id, auth_mode, pool_group, priority, token_generation,
                        health_state, expires_at_ms, cooldown_until_ms, failure_tier, egress_proxy_url
                 FROM provider_connections
                 WHERE pool_group = ?1
                   AND enabled = 1
                   AND (
                       health_state IN ('active', 'degraded')
                       OR (health_state IN ('cooldown', 'rate_limited')
                           AND cooldown_until_ms IS NOT NULL
                           AND cooldown_until_ms <= ?2)
                   )
                   AND (cooldown_until_ms IS NULL OR cooldown_until_ms <= ?2)
                   AND (expires_at_ms IS NULL OR expires_at_ms > ?2)
                 ORDER BY priority ASC, connection_id ASC
                 LIMIT 1",
                params![pool_group, now_sql],
                row_to_pool_meta,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn get_session_checkpoint(
        &self,
        session_id: &str,
    ) -> Result<Option<Vec<u8>>, ConnectionRepositoryError> {
        if session_id.trim().is_empty() {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid session_id",
            ));
        }
        self.connection
            .query_row(
                "SELECT continuation_checkpoint FROM session_affinity WHERE session_id = ?1",
                params![session_id],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map(|opt| opt.flatten())
            .map_err(Into::into)
    }

    /// Pin a session to an upstream connection with optional bounded portable continuation checkpoint.
    pub fn bind_session_affinity(
        &mut self,
        session_id: &str,
        pool_group: &str,
        connection_id: &str,
        continuation_checkpoint: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<SessionAffinityRecord, ConnectionRepositoryError> {
        if session_id.trim().is_empty()
            || session_id.len() > MAX_SESSION_ID_BYTES
            || pool_group.trim().is_empty()
            || pool_group.len() > MAX_POOL_GROUP_BYTES
            || connection_id.trim().is_empty()
            || now_ms == 0
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid session affinity parameters",
            ));
        }
        let cp_bytes = continuation_checkpoint.map_or(0, <[u8]>::len);
        if cp_bytes > MAX_CHECKPOINT_BYTES {
            return Err(ConnectionRepositoryError::InvalidInput(
                "continuation checkpoint exceeds 8 MiB per-checkpoint cap",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conn_info: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT enabled, token_generation, pool_group
                 FROM provider_connections
                 WHERE connection_id = ?1",
                params![connection_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((enabled, token_gen_raw, conn_pool)) = conn_info else {
            return Err(ConnectionRepositoryError::NotFound);
        };
        if enabled != 1 || conn_pool != pool_group {
            return Err(ConnectionRepositoryError::Conflict(
                "connection is disabled or does not belong to pool_group",
            ));
        }
        if cp_bytes > 0 {
            let (other_count, other_bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(checkpoint_bytes), 0)
                 FROM session_affinity
                 WHERE checkpoint_bytes > 0 AND session_id != ?1",
                params![session_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if (other_count as usize) >= MAX_CHECKPOINT_COUNT {
                return Err(ConnectionRepositoryError::Conflict(
                    "session checkpoint count exceeds 128 cap",
                ));
            }
            if (other_bytes as usize).saturating_add(cp_bytes) > MAX_TOTAL_CHECKPOINT_BYTES {
                return Err(ConnectionRepositoryError::Conflict(
                    "total session checkpoint bytes exceed 64 MiB cap",
                ));
            }
        }
        let token_generation = parse_u64(token_gen_raw)?;
        let now_sql = i64::try_from(now_ms)
            .map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?;
        tx.execute(
            "INSERT INTO session_affinity
                 (session_id, pool_group, connection_id, token_generation,
                  continuation_checkpoint, checkpoint_bytes, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(session_id) DO UPDATE SET
                 pool_group = excluded.pool_group,
                 connection_id = excluded.connection_id,
                 token_generation = excluded.token_generation,
                 continuation_checkpoint = excluded.continuation_checkpoint,
                 checkpoint_bytes = excluded.checkpoint_bytes,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                session_id,
                pool_group,
                connection_id,
                token_gen_raw,
                continuation_checkpoint,
                cp_bytes as i64,
                now_sql,
            ],
        )?;
        tx.commit()?;
        Ok(SessionAffinityRecord {
            session_id: session_id.to_string(),
            pool_group: pool_group.to_string(),
            connection_id: connection_id.to_string(),
            token_generation,
            checkpoint_bytes: cp_bytes,
            updated_at_ms: now_ms,
        })
    }

    /// Resolve a session's upstream account binding. Fails closed (`409 AccountBindingUnavailable`)
    /// whenever the pinned upstream account is cooling/disabled/revoked without a portable checkpoint.
    pub fn resolve_session_affinity(
        &self,
        session_id: &str,
        now_ms: u64,
    ) -> Result<SessionAffinityResolution, ConnectionRepositoryError> {
        if session_id.trim().is_empty() || now_ms == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid session affinity resolution query",
            ));
        }
        let row: Option<(String, String, i64, i64)> = self
            .connection
            .query_row(
                "SELECT pool_group, connection_id, token_generation, checkpoint_bytes
                 FROM session_affinity
                 WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((pool_group, pinned_conn_id, _pinned_gen, cp_bytes_raw)) = row else {
            return Err(ConnectionRepositoryError::NotFound);
        };
        let cp_bytes = usize::try_from(cp_bytes_raw).unwrap_or(0);
        let pinned = self
            .connection
            .query_row(
                "SELECT enabled, health_state, cooldown_until_ms, expires_at_ms, token_generation, auth_mode, protocol
                 FROM provider_connections
                 WHERE connection_id = ?1",
                params![pinned_conn_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        let mut pinned_mode_a_only = false;
        if let Some((
            enabled,
            health_state,
            cooldown_until,
            expires_at,
            current_gen_raw,
            auth_mode,
            protocol,
        )) = pinned
        {
            pinned_mode_a_only = DualModeAuthPolicy::classify(&auth_mode, &protocol)
                == DualModeAuthPolicy::ModeAInteractiveOnly;
            let current_gen = parse_u64(current_gen_raw)?;
            let cooling =
                cooldown_until.is_some_and(|c| u64::try_from(c).ok().is_some_and(|v| v > now_ms));
            let expired =
                expires_at.is_some_and(|e| u64::try_from(e).ok().is_some_and(|v| v <= now_ms));
            let healthy_state = matches!(health_state.as_str(), "active" | "degraded")
                || (matches!(health_state.as_str(), "cooldown" | "rate_limited")
                    && cooldown_until
                        .is_some_and(|c| u64::try_from(c).ok().is_some_and(|v| v <= now_ms)));
            if enabled == 1 && healthy_state && !cooling && !expired {
                return Ok(SessionAffinityResolution::Bound {
                    connection_id: pinned_conn_id,
                    token_generation: current_gen,
                });
            }
        }
        if pinned_mode_a_only {
            return Ok(SessionAffinityResolution::AccountBindingUnavailable {
                status_code: 409,
                reason: "Mode A interactive consumer session cannot auto-failover across pool accounts",
            });
        }
        if cp_bytes == 0 {
            return Ok(SessionAffinityResolution::AccountBindingUnavailable {
                status_code: 409,
                reason: "pinned upstream account unavailable without portable continuation checkpoint",
            });
        }
        if let Some(replacement) = self.select_pool_connection(&pool_group, now_ms)? {
            return Ok(SessionAffinityResolution::PortableFailover {
                previous_connection_id: pinned_conn_id,
                connection_id: replacement.connection_id,
                token_generation: replacement.token_generation,
                checkpoint_bytes: cp_bytes,
            });
        }
        Ok(SessionAffinityResolution::AccountBindingUnavailable {
            status_code: 409,
            reason: "no healthy replacement account available in pool_group",
        })
    }

    pub fn enroll_pairing_xx_connection(
        &mut self,
        connection_id: &str,
        provider_kind: &str,
        endpoint: &str,
        protocol: &str,
        secret_ref: Option<&str>,
        operator_approval_ref: &str,
        pairing_expires_at_ms: u64,
        policy: TransportLinkPolicyInput,
    ) -> Result<(ConnectionRecord, TransportLinkPolicyRecord), ConnectionRepositoryError> {
        if operator_approval_ref.trim().is_empty()
            || operator_approval_ref.len() > 128
            || policy.pairing_mode != PairingMode::PairingXx
            || pairing_expires_at_ms <= policy.updated_at_ms
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "PAIRING_XX requires explicit operator approval and future expiry",
            ));
        }
        validate_connection_with_pairing(
            connection_id,
            provider_kind,
            endpoint,
            protocol,
            secret_ref,
            policy.updated_at_ms,
            true,
        )?;
        let scheme = endpoint
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or_default();
        if !is_beyond_internet_scheme(scheme) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "PAIRING_XX applies only to beyond-internet endpoints",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT revision FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| row.get(0),
            )
            .optional()?;
        if current.is_some() {
            return Err(ConnectionRepositoryError::Conflict(
                "PAIRING_XX enrollment requires a fresh connection_id",
            ));
        }
        let conn_rev = 1u64;
        tx.execute(
            "INSERT INTO provider_connections
                (connection_id, provider_kind, endpoint, protocol, secret_ref, enabled, revision, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)",
            params![
                connection_id,
                provider_kind,
                endpoint,
                protocol,
                secret_ref,
                i64::try_from(conn_rev).map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(policy.updated_at_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
            ],
        )?;
        let mut bounded_policy = policy;
        bounded_policy.connection_id = connection_id.to_string();
        bounded_policy.pairing_expires_at_ms = Some(pairing_expires_at_ms);
        bounded_policy.expected_connection_revision = conn_rev;
        validate_transport_link_policy_input(&bounded_policy, endpoint)?;
        write_transport_policy_row(&tx, &bounded_policy, conn_rev)?;
        tx.commit()?;
        let conn_rec = self
            .get_connection(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let pol_rec = self
            .get_transport_link_policy(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        Ok((conn_rec, pol_rec))
    }

    pub fn finalize_pairing_xx_pin(
        &mut self,
        connection_id: &str,
        pinned_endpoint: &str,
        peer_static_pubkey_hex: &str,
        expected_connection_revision: u64,
        updated_at_ms: u64,
    ) -> Result<(ConnectionRecord, TransportLinkPolicyRecord), ConnectionRepositoryError> {
        validate_endpoint(pinned_endpoint)?;
        if !is_valid_pinned_pubkey_hex(peer_static_pubkey_hex) || updated_at_ms == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "pinned peer static pubkey must be 32 or 64 lowercase hex chars",
            ));
        }
        if endpoint_pinned_pubkey_hex(pinned_endpoint) != Some(peer_static_pubkey_hex) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "pinned_endpoint pubkey does not match peer_static_pubkey_hex",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_policy = get_transport_link_policy_on_conn(&tx, connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let current_rev: Option<i64> = tx
            .query_row(
                "SELECT revision FROM provider_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| row.get(0),
            )
            .optional()?;
        if current_rev.and_then(|v| u64::try_from(v).ok()) != Some(expected_connection_revision) {
            return Err(ConnectionRepositoryError::Conflict(
                "connection revision conflict",
            ));
        }
        let next_rev = expected_connection_revision
            .checked_add(1)
            .ok_or(ConnectionRepositoryError::Conflict("revision overflow"))?;
        tx.execute(
            "UPDATE provider_connections
             SET endpoint = ?1, revision = ?2, updated_at_ms = ?3
             WHERE connection_id = ?4",
            params![
                pinned_endpoint,
                i64::try_from(next_rev)
                    .map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                i64::try_from(updated_at_ms).map_err(|_| {
                    ConnectionRepositoryError::InvalidInput("timestamp out of range")
                })?,
                connection_id,
            ],
        )?;
        let pinned_input = TransportLinkPolicyInput {
            connection_id: existing_policy.connection_id,
            transport_class: existing_policy.transport_class,
            peer_static_pubkey_hex: peer_static_pubkey_hex.to_string(),
            pairing_mode: PairingMode::PinnedIk,
            pairing_expires_at_ms: None,
            regulatory_domain: existing_policy.regulatory_domain,
            mtu_bytes: existing_policy.mtu_bytes,
            max_tx_power_dbm: existing_policy.max_tx_power_dbm,
            duty_cycle_ppm: existing_policy.duty_cycle_ppm,
            dwell_time_ms_cap: existing_policy.dwell_time_ms_cap,
            tariff_cap_minor_units: existing_policy.tariff_cap_minor_units,
            allowed_wire_classes: existing_policy.allowed_wire_classes,
            band_freq_khz: existing_policy.band_freq_khz,
            tier2_declaration_id: existing_policy.tier2_declaration_id,
            allow_unencrypted_amateur: existing_policy.allow_unencrypted_amateur,
            coax_interlock_confirmed: existing_policy.coax_interlock_confirmed,
            expected_connection_revision: next_rev,
            updated_at_ms,
        };
        validate_transport_link_policy_input(&pinned_input, pinned_endpoint)?;
        write_transport_policy_row(&tx, &pinned_input, next_rev)?;
        tx.commit()?;
        let conn = self
            .get_connection(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let pol = self
            .get_transport_link_policy(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        Ok((conn, pol))
    }

    pub fn upsert_transport_link_policy(
        &mut self,
        input: TransportLinkPolicyInput,
    ) -> Result<TransportLinkPolicyRecord, ConnectionRepositoryError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conn_row: Option<(String, i64)> = tx
            .query_row(
                "SELECT endpoint, revision FROM provider_connections WHERE connection_id = ?1",
                params![input.connection_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((endpoint, current_rev_i64)) = conn_row else {
            return Err(ConnectionRepositoryError::NotFound);
        };
        let current_rev = parse_u64(current_rev_i64)?;
        if current_rev != input.expected_connection_revision {
            return Err(ConnectionRepositoryError::Conflict(
                "connection revision conflict",
            ));
        }
        validate_transport_link_policy_input(&input, &endpoint)?;

        let existing_rev: Option<i64> = tx
            .query_row(
                "SELECT connection_revision FROM transport_link_policies WHERE connection_id = ?1",
                params![input.connection_id],
                |row| row.get(0),
            )
            .optional()?;
        // Mutating an existing link policy bumps `provider_connections.revision` so all prior
        // `connection_egress_grants` fail closed immediately until re-authorized.
        let effective_rev = if existing_rev.is_some() {
            let bumped = current_rev
                .checked_add(1)
                .ok_or(ConnectionRepositoryError::Conflict("revision overflow"))?;
            tx.execute(
                "UPDATE provider_connections SET revision = ?1, updated_at_ms = ?2 WHERE connection_id = ?3",
                params![
                    i64::try_from(bumped).map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
                    i64::try_from(input.updated_at_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
                    input.connection_id,
                ],
            )?;
            bumped
        } else {
            current_rev
        };
        write_transport_policy_row(&tx, &input, effective_rev)?;
        tx.commit()?;
        self.get_transport_link_policy(&input.connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)
    }

    pub fn get_transport_link_policy(
        &self,
        connection_id: &str,
    ) -> Result<Option<TransportLinkPolicyRecord>, ConnectionRepositoryError> {
        self.connection
            .query_row(
                "SELECT connection_id, connection_revision, transport_class, peer_static_pubkey_hex,
                        pairing_mode, pairing_expires_at_ms, regulatory_domain, mtu_bytes,
                        max_tx_power_dbm, duty_cycle_ppm, dwell_time_ms_cap, tariff_cap_minor_units,
                        allowed_wire_classes_json, band_freq_khz, tier2_declaration_id,
                        allow_unencrypted_amateur, coax_interlock_confirmed, updated_at_ms
                 FROM transport_link_policies WHERE connection_id = ?1",
                params![connection_id],
                row_to_transport_policy,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn admit_transport_tx(
        &mut self,
        req: &TransportTxRequest,
    ) -> Result<TransportTxReceipt, ConnectionRepositoryError> {
        if req.now_ms == 0
            || req.expected_connection_revision == 0
            || req.connection_id.trim().is_empty()
            || req.destination_endpoint.trim().is_empty()
            || req.workspace_id.trim().is_empty()
            || req.owner_id.trim().is_empty()
            || req.data_class.trim().is_empty()
            || req.operation.trim().is_empty()
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "invalid transport TX request",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conn = tx
            .query_row(
                "SELECT connection_id, provider_kind, endpoint, protocol, secret_ref, enabled, revision, updated_at_ms
                 FROM provider_connections WHERE connection_id = ?1",
                params![&req.connection_id],
                row_to_connection,
            )
            .optional()?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let policy = get_transport_link_policy_on_conn(&tx, &req.connection_id)?
            .ok_or(ConnectionRepositoryError::PermissionDenied)?;

        if conn.revision != req.expected_connection_revision {
            return Err(ConnectionRepositoryError::Conflict(
                "connection revision conflict",
            ));
        }
        if policy.connection_revision != conn.revision {
            return Err(ConnectionRepositoryError::PermissionDenied);
        }
        if req.destination_endpoint != conn.endpoint {
            return Err(ConnectionRepositoryError::PermissionDenied);
        }
        match policy.pairing_mode {
            PairingMode::PinnedIk => {
                if !is_valid_pinned_pubkey_hex(&req.peer_static_pubkey_hex)
                    || req.peer_static_pubkey_hex != policy.peer_static_pubkey_hex
                {
                    return Err(ConnectionRepositoryError::PermissionDenied);
                }
            }
            PairingMode::PairingXx => {
                if req.operation != "pair"
                    || !policy
                        .pairing_expires_at_ms
                        .is_some_and(|exp| exp > req.now_ms)
                {
                    return Err(ConnectionRepositoryError::PermissionDenied);
                }
            }
        }
        if !policy
            .allowed_wire_classes
            .iter()
            .any(|c| c == &req.data_class)
        {
            return Err(ConnectionRepositoryError::PermissionDenied);
        }
        if !egress_allowed_on_conn(
            &tx,
            &req.workspace_id,
            &req.owner_id,
            &req.connection_id,
            &req.data_class,
            &req.operation,
            req.now_ms,
        )? {
            return Err(ConnectionRepositoryError::PermissionDenied);
        }

        let Some(scheme) = endpoint_scheme(&conn.endpoint) else {
            return Err(ConnectionRepositoryError::PermissionDenied);
        };
        if !is_scheme_compatible_with_transport_class(scheme, &policy.transport_class) {
            return Err(ConnectionRepositoryError::PermissionDenied);
        }

        // Enforce FCC Part 97 no-encryption rule on amateur bands.
        if is_part97_amateur(&policy.regulatory_domain, req.freq_khz)
            || is_part97_amateur(&policy.regulatory_domain, policy.band_freq_khz)
        {
            if req.encrypted {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "FCC Part 97 prohibits encrypted/obscured transmissions on amateur radio bands",
                ));
            }
        }

        // Enforce RX-only default for SDR unless LAB_COAX_ONLY + coax interlock + attenuated-tx endpoint.
        if policy.transport_class == "sdr" || conn.endpoint.starts_with("sdr://") {
            if policy.regulatory_domain != "LAB_COAX_ONLY"
                || !policy.coax_interlock_confirmed
                || !conn.endpoint.contains("/attenuated-tx/")
                || req.tx_power_dbm > 15
            {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "SDR TX blocked: RX-only default requires LAB_COAX_ONLY interlock and <= 15 dBm attenuated coax",
                ));
            }
        }

        if (matches!(policy.transport_class.as_str(), "sms" | "sbd")
            || matches!(scheme, "sms" | "sbd"))
            && policy.tariff_cap_minor_units.is_none()
        {
            return Err(ConnectionRepositoryError::RegulatoryBlocked(
                "metered sms/sbd connections require an explicit tariff_cap_minor_units ceiling",
            ));
        }

        if req.tx_power_dbm > policy.max_tx_power_dbm {
            return Err(ConnectionRepositoryError::RegulatoryBlocked(
                "requested TX power exceeds regulatory/policy cap",
            ));
        }

        let effective_freq_khz = if req.freq_khz != 0 {
            req.freq_khz
        } else {
            policy.band_freq_khz
        };
        if policy.regulatory_domain != "US_FCC_915" {
            if policy.band_freq_khz != 0 && effective_freq_khz != policy.band_freq_khz {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "requested freq_khz does not match bound connection policy band_freq_khz",
                ));
            }
            if let Some(uri_freq) = endpoint_freq_khz(&conn.endpoint)
                && effective_freq_khz != uri_freq
            {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "requested freq_khz does not match connection endpoint URI frequency",
                ));
            }
        }
        let (subband_key, window_ms, budget_cap_ms) = resolve_regulatory_airtime_window(
            &policy,
            effective_freq_khz,
            req.sf,
            req.bw_khz,
            req.tx_power_dbm,
            req.airtime_ms,
        )?;
        let remaining_airtime = if let Some(cap_ms) = budget_cap_ms {
            let cutoff_ms = req.now_ms.saturating_sub(window_ms);
            let used_ms_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(airtime_ms), 0)
                 FROM transport_airtime_ledger
                 WHERE connection_id = ?1 AND subband_key = ?2 AND tx_started_at_ms >= ?3",
                params![
                    req.connection_id,
                    subband_key,
                    i64::try_from(cutoff_ms).unwrap_or(0)
                ],
                |row| row.get(0),
            )?;
            let used_ms = u64::try_from(used_ms_i64).unwrap_or(u64::MAX);
            if used_ms.saturating_add(req.airtime_ms) > cap_ms {
                return Err(ConnectionRepositoryError::BudgetExceeded(
                    "rolling regulatory airtime/dwell budget exhausted",
                ));
            }
            if req.airtime_ms > 0 {
                tx.execute(
                    "INSERT INTO transport_airtime_ledger
                        (connection_id, subband_key, tx_started_at_ms, airtime_ms, freq_khz, sf, bw_khz, tx_power_dbm)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        req.connection_id,
                        subband_key,
                        i64::try_from(req.now_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
                        i64::try_from(req.airtime_ms).map_err(|_| ConnectionRepositoryError::InvalidInput("airtime out of range"))?,
                        i64::from(effective_freq_khz),
                        i64::from(req.sf),
                        i64::from(req.bw_khz),
                        i64::from(req.tx_power_dbm),
                    ],
                )?;
            }
            Some(cap_ms - (used_ms + req.airtime_ms))
        } else {
            None
        };

        let remaining_tariff = if let Some(cap_minor) = policy.tariff_cap_minor_units {
            let used_minor_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(cost_minor_units), 0)
                 FROM transport_tariff_ledger
                 WHERE connection_id = ?1",
                params![req.connection_id],
                |row| row.get(0),
            )?;
            let used_minor = u64::try_from(used_minor_i64).unwrap_or(u64::MAX);
            if used_minor.saturating_add(req.cost_minor_units) > cap_minor {
                return Err(ConnectionRepositoryError::BudgetExceeded(
                    "metered minor-currency SMS/SBD tariff cap exceeded",
                ));
            }
            if req.cost_minor_units > 0 || req.message_units > 0 {
                tx.execute(
                    "INSERT INTO transport_tariff_ledger
                        (connection_id, recorded_at_ms, cost_minor_units, message_units)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        req.connection_id,
                        i64::try_from(req.now_ms).map_err(|_| {
                            ConnectionRepositoryError::InvalidInput("timestamp out of range")
                        })?,
                        i64::try_from(req.cost_minor_units).map_err(|_| {
                            ConnectionRepositoryError::InvalidInput("cost out of range")
                        })?,
                        i64::from(req.message_units),
                    ],
                )?;
            }
            Some(cap_minor - (used_minor + req.cost_minor_units))
        } else {
            None
        };

        tx.commit()?;
        Ok(TransportTxReceipt {
            connection_id: req.connection_id.clone(),
            connection_revision: conn.revision,
            data_class: req.data_class.clone(),
            subband_key,
            remaining_airtime_ms: remaining_airtime,
            remaining_tariff_minor_units: remaining_tariff,
        })
    }

    pub fn remaining_airtime_budget_ms(
        &self,
        connection_id: &str,
        freq_khz: u32,
        now_ms: u64,
    ) -> Result<Option<u64>, ConnectionRepositoryError> {
        let policy = self
            .get_transport_link_policy(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let effective_freq = if freq_khz != 0 {
            freq_khz
        } else {
            policy.band_freq_khz
        };
        let (subband_key, window_ms, cap_opt) = resolve_regulatory_airtime_window(
            &policy,
            effective_freq,
            7,
            125,
            policy.max_tx_power_dbm,
            0,
        )?;
        let Some(cap_ms) = cap_opt else {
            return Ok(None);
        };
        let cutoff_ms = now_ms.saturating_sub(window_ms);
        let used_i64: i64 = self.connection.query_row(
            "SELECT COALESCE(SUM(airtime_ms), 0)
             FROM transport_airtime_ledger
             WHERE connection_id = ?1 AND subband_key = ?2 AND tx_started_at_ms >= ?3",
            params![
                connection_id,
                subband_key,
                i64::try_from(cutoff_ms).unwrap_or(0)
            ],
            |row| row.get(0),
        )?;
        let used = u64::try_from(used_i64).unwrap_or(u64::MAX);
        Ok(Some(cap_ms.saturating_sub(used)))
    }

    pub fn remaining_tariff_budget_minor_units(
        &self,
        connection_id: &str,
    ) -> Result<Option<u64>, ConnectionRepositoryError> {
        let policy = self
            .get_transport_link_policy(connection_id)?
            .ok_or(ConnectionRepositoryError::NotFound)?;
        let Some(cap) = policy.tariff_cap_minor_units else {
            return Ok(None);
        };
        let used_i64: i64 = self.connection.query_row(
            "SELECT COALESCE(SUM(cost_minor_units), 0)
             FROM transport_tariff_ledger
             WHERE connection_id = ?1",
            params![connection_id],
            |row| row.get(0),
        )?;
        let used = u64::try_from(used_i64).unwrap_or(u64::MAX);
        Ok(Some(cap.saturating_sub(used)))
    }
}

fn validate_connection(
    connection_id: &str,
    provider_kind: &str,
    endpoint: &str,
    protocol: &str,
    secret_ref: Option<&str>,
    updated_at_ms: u64,
) -> Result<(), ConnectionRepositoryError> {
    validate_connection_with_pairing(
        connection_id,
        provider_kind,
        endpoint,
        protocol,
        secret_ref,
        updated_at_ms,
        false,
    )
}

fn validate_connection_with_pairing(
    connection_id: &str,
    provider_kind: &str,
    endpoint: &str,
    protocol: &str,
    secret_ref: Option<&str>,
    updated_at_ms: u64,
    allow_pairing_xx: bool,
) -> Result<(), ConnectionRepositoryError> {
    if connection_id.trim().is_empty() || connection_id.len() > MAX_CONNECTION_ID_BYTES {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid connection_id",
        ));
    }
    if provider_kind.trim().is_empty() || provider_kind.len() > MAX_PROVIDER_KIND_BYTES {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid provider_kind",
        ));
    }
    let _ = classify_connection_protocol(protocol)?;
    validate_endpoint_with_pairing(endpoint, allow_pairing_xx)?;
    if let Some(secret_ref) = secret_ref {
        let valid_os_keyring_reference = secret_ref
            .strip_prefix("os-keyring:")
            .map(|account| {
                !account.is_empty()
                    && account.len() <= 255
                    && account.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
                    })
            })
            .unwrap_or(false);
        let allowed_prefix = [
            "windows-credential:",
            "keychain:",
            "secret-service:",
            "env:",
            "session:",
        ]
        .iter()
        .any(|prefix| secret_ref.starts_with(prefix));
        if secret_ref.trim().is_empty()
            || secret_ref.len() > MAX_SECRET_REF_BYTES
            || !(valid_os_keyring_reference || allowed_prefix)
        {
            return Err(ConnectionRepositoryError::InvalidInput(
                "secret_ref must be an opaque platform reference",
            ));
        }
    }
    if updated_at_ms == 0 {
        return Err(ConnectionRepositoryError::InvalidInput(
            "timestamp must be non-zero",
        ));
    }
    Ok(())
}

pub fn is_beyond_internet_scheme(scheme: &str) -> bool {
    matches!(
        scheme,
        "ble" | "rfcomm" | "lora" | "rns" | "dtn" | "sms" | "coap+nbiot" | "sbd" | "serial" | "sdr"
    )
}

pub fn is_valid_pinned_pubkey_hex(segment: &str) -> bool {
    matches!(segment.len(), 32 | 64)
        && segment
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn endpoint_pinned_pubkey_hex(endpoint: &str) -> Option<&str> {
    let (_, authority) = endpoint.split_once("://")?;
    let last = authority.rsplit('/').next()?;
    is_valid_pinned_pubkey_hex(last).then_some(last)
}

pub fn validate_endpoint(endpoint: &str) -> Result<(), ConnectionRepositoryError> {
    validate_endpoint_with_pairing(endpoint, false)
}

pub fn validate_endpoint_with_pairing(
    endpoint: &str,
    allow_pairing_xx: bool,
) -> Result<(), ConnectionRepositoryError> {
    if endpoint.len() > MAX_ENDPOINT_BYTES
        || endpoint.chars().any(char::is_whitespace)
        || endpoint.contains('?')
        || endpoint.contains('#')
        || endpoint.chars().any(char::is_control)
    {
        return Err(ConnectionRepositoryError::InvalidInput("invalid endpoint"));
    }
    let Some((scheme, authority)) = endpoint.split_once("://") else {
        return Err(ConnectionRepositoryError::InvalidInput(
            "endpoint requires a URL scheme",
        ));
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(ConnectionRepositoryError::InvalidInput(
            "endpoint scheme or authority is not allowed",
        ));
    }
    if matches!(scheme, "http" | "https") {
        if endpoint.contains('\\') || authority.contains('\\') {
            return Err(ConnectionRepositoryError::InvalidInput(
                "endpoint scheme or authority is not allowed",
            ));
        }
        let host = authority.split('/').next().unwrap_or_default();
        if host.is_empty() {
            return Err(ConnectionRepositoryError::InvalidInput(
                "endpoint host is not allowed",
            ));
        }
        if scheme == "http" && !is_loopback_host(host) {
            return Err(ConnectionRepositoryError::InvalidInput(
                "plain HTTP is allowed only for loopback endpoints",
            ));
        }
        return Ok(());
    }
    if !is_beyond_internet_scheme(scheme) {
        return Err(ConnectionRepositoryError::InvalidInput(
            "endpoint scheme or authority is not allowed",
        ));
    }
    let segments: Vec<&str> = authority.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "beyond-internet endpoint contains invalid path segments",
        ));
    }
    let last = *segments.last().unwrap_or(&"");
    let has_valid_key =
        is_valid_pinned_pubkey_hex(last) || (allow_pairing_xx && last == "pairing-xx");
    if !has_valid_key {
        return Err(ConnectionRepositoryError::InvalidInput(
            "beyond-internet endpoint requires a pinned 32/64-hex peer static pubkey (unless enrolled in PAIRING_XX)",
        ));
    }
    match scheme {
        "ble" | "coap+nbiot" | "sbd" | "dtn" => {
            if segments.len() < 2 {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "beyond-internet endpoint missing destination or pinned peer pubkey",
                ));
            }
            if scheme == "dtn"
                && segments[0] == "ipn"
                && (segments.len() < 3 || !segments[1].contains('.'))
            {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "dtn://ipn endpoint must be dtn://ipn/<node>.<svc>/<pubkey>",
                ));
            }
        }
        "rns" => {
            if segments.is_empty() || segments.len() > 2 {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "rns endpoint must be rns://<dest-hash> or rns://<iface>/<dest-hash>",
                ));
            }
        }
        "rfcomm" => {
            if segments.len() != 3
                || !segments[1]
                    .parse::<u8>()
                    .is_ok_and(|ch| (1..=30).contains(&ch))
            {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "rfcomm endpoint must be rfcomm://<addr>/<1..30>/<pubkey>",
                ));
            }
        }
        "lora" => {
            if segments.len() != 3 || !segments[1].parse::<u32>().is_ok_and(|khz| khz > 0) {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "lora endpoint must be lora://<profile>/<freq-khz>/<pubkey>",
                ));
            }
        }
        "sms" => {
            if segments.len() != 2 {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "sms endpoint must be sms://<e164>/<pubkey>",
                ));
            }
            let digits = segments[0].strip_prefix('+').unwrap_or(segments[0]);
            if !(3..=16).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "sms endpoint requires valid E.164 recipient digits",
                ));
            }
        }
        "serial" => {
            if segments.len() != 3 || !segments[1].parse::<u32>().is_ok_and(|baud| baud >= 300) {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "serial endpoint must be serial://<port-id>/<baud>/<pubkey>",
                ));
            }
        }
        "sdr" => {
            if segments.len() != 4
                || !matches!(segments[1], "rx-only" | "attenuated-tx")
                || !segments[2].parse::<u32>().is_ok_and(|khz| khz > 0)
            {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "sdr endpoint must be sdr://<driver>/<rx-only|attenuated-tx>/<freq-khz>/<pubkey>",
                ));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn get_transport_link_policy_on_conn(
    conn: &Connection,
    connection_id: &str,
) -> Result<Option<TransportLinkPolicyRecord>, ConnectionRepositoryError> {
    conn.query_row(
        "SELECT connection_id, connection_revision, transport_class, peer_static_pubkey_hex,
                pairing_mode, pairing_expires_at_ms, regulatory_domain, mtu_bytes,
                max_tx_power_dbm, duty_cycle_ppm, dwell_time_ms_cap, tariff_cap_minor_units,
                allowed_wire_classes_json, band_freq_khz, tier2_declaration_id,
                allow_unencrypted_amateur, coax_interlock_confirmed, updated_at_ms
         FROM transport_link_policies WHERE connection_id = ?1",
        params![connection_id],
        row_to_transport_policy,
    )
    .optional()
    .map_err(Into::into)
}

fn egress_allowed_on_conn(
    conn: &Connection,
    workspace_id: &str,
    owner_id: &str,
    connection_id: &str,
    data_class: &str,
    operation: &str,
    now_ms: u64,
) -> Result<bool, ConnectionRepositoryError> {
    if workspace_id.trim().is_empty()
        || owner_id.trim().is_empty()
        || connection_id.trim().is_empty()
        || data_class.trim().is_empty()
        || operation.trim().is_empty()
        || now_ms == 0
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid egress check",
        ));
    }
    let allowed: Option<EgressCheckRow> = conn
        .query_row(
            "SELECT g.connection_revision, c.revision, g.expires_at_ms,
                    g.revoked_at_ms, c.enabled, c.endpoint
             FROM connection_egress_grants g
             JOIN provider_connections c ON c.connection_id = g.connection_id
             WHERE g.workspace_id = ?1 AND g.owner_id = ?2 AND g.connection_id = ?3 AND g.data_class = ?4 AND g.operation = ?5",
            params![workspace_id, owner_id, connection_id, data_class, operation],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((
        grant_connection_revision,
        current_connection_revision,
        expires_at_ms,
        revoked_at_ms,
        enabled,
        endpoint,
    )) = allowed
    else {
        return Ok(false);
    };
    let not_expired = expires_at_ms.is_none_or(|expires| {
        u64::try_from(expires)
            .ok()
            .is_some_and(|value| value > now_ms)
    });
    if enabled != 1
        || revoked_at_ms.is_some()
        || grant_connection_revision != current_connection_revision
        || !not_expired
    {
        return Ok(false);
    }
    if let Some((scheme, _)) = endpoint.split_once("://")
        && is_beyond_internet_scheme(scheme)
    {
        let Some(policy) = get_transport_link_policy_on_conn(conn, connection_id)? else {
            return Ok(false);
        };
        if i64::try_from(policy.connection_revision).ok() != Some(current_connection_revision) {
            return Ok(false);
        }
        if policy.pairing_mode == PairingMode::PairingXx
            && !policy.pairing_expires_at_ms.is_some_and(|exp| exp > now_ms)
        {
            return Ok(false);
        }
        if !policy.allowed_wire_classes.iter().any(|c| c == data_class) {
            return Ok(false);
        }
        if is_part97_amateur(&policy.regulatory_domain, policy.band_freq_khz)
            && is_encrypted_wire_class(data_class)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_loopback_host(authority: &str) -> bool {
    if authority.contains('\\') {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, rest)) = after_open.split_once(']') else {
            return false;
        };
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
                return false;
            }
        }
        return host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port_opt
        && (port_str.is_empty() || !port_str.parse::<u16>().is_ok_and(|p| p > 0))
    {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn validate_model(
    connection_id: &str,
    model_id: &str,
    family: Option<&str>,
    capabilities: &[String],
    context_limit: Option<u64>,
    output_limit: Option<u64>,
    source: &str,
    observed_at_ms: u64,
) -> Result<(), ConnectionRepositoryError> {
    if connection_id.trim().is_empty()
        || model_id.trim().is_empty()
        || model_id.len() > MAX_MODEL_ID_BYTES
        || source.trim().is_empty()
        || source.len() > 32
        || observed_at_ms == 0
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid model descriptor",
        ));
    }
    if family.is_some_and(|value| value.trim().is_empty() || value.len() > 128)
        || context_limit.is_some_and(|value| value == 0)
        || output_limit.is_some_and(|value| value == 0)
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid model capability metadata",
        ));
    }
    if !matches!(source, "manual" | "discovered") {
        return Err(ConnectionRepositoryError::InvalidInput(
            "model source must be manual or discovered",
        ));
    }
    if capabilities.len() > MAX_CAPABILITIES {
        return Err(ConnectionRepositoryError::InvalidInput(
            "too many model capabilities",
        ));
    }
    Ok(())
}

fn validate_egress(
    workspace_id: &str,
    owner_id: &str,
    grant_id: &str,
    connection_id: &str,
    data_class: &str,
    operation: &str,
    expires_at_ms: Option<u64>,
    updated_at_ms: u64,
) -> Result<(), ConnectionRepositoryError> {
    if workspace_id.trim().is_empty()
        || workspace_id.len() > 128
        || owner_id.trim().is_empty()
        || owner_id.len() > 128
        || grant_id.trim().is_empty()
        || grant_id.len() > MAX_GRANT_ID_BYTES
        || connection_id.trim().is_empty()
        || data_class.trim().is_empty()
        || data_class.len() > MAX_DATA_CLASS_BYTES
        || operation.trim().is_empty()
        || operation.len() > MAX_OPERATION_BYTES
        || updated_at_ms == 0
        || expires_at_ms.is_some_and(|value| value == 0)
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid egress grant",
        ));
    }
    Ok(())
}

fn canonical_capabilities(values: &[String]) -> Result<Vec<String>, ConnectionRepositoryError> {
    let mut capabilities = values.to_vec();
    if capabilities
        .iter()
        .any(|value| value.trim().is_empty() || value.len() > MAX_CAPABILITY_BYTES)
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid model capability",
        ));
    }
    capabilities.sort();
    capabilities.dedup();
    Ok(capabilities)
}

fn parse_u64(value: i64) -> Result<u64, ConnectionRepositoryError> {
    u64::try_from(value)
        .map_err(|_| ConnectionRepositoryError::InvalidInput("stored integer out of range"))
}

fn row_to_connection(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionRecord> {
    Ok(ConnectionRecord {
        connection_id: row.get(0)?,
        provider_kind: row.get(1)?,
        endpoint: row.get(2)?,
        protocol: row.get(3)?,
        secret_ref: row.get(4)?,
        enabled: row.get::<_, i64>(5)? == 1,
        revision: parse_sql_u64(row.get(6)?, 6)?,
        updated_at_ms: parse_sql_u64(row.get(7)?, 7)?,
    })
}

fn row_to_model(row: &rusqlite::Row<'_>) -> rusqlite::Result<ModelDescriptorRecord> {
    let capabilities_json: String = row.get(3)?;
    let capabilities = serde_json::from_str(&capabilities_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(ModelDescriptorRecord {
        connection_id: row.get(0)?,
        model_id: row.get(1)?,
        family: row.get(2)?,
        capabilities,
        context_limit: row
            .get::<_, Option<i64>>(4)?
            .map(|value| parse_sql_u64(value, 4))
            .transpose()?,
        output_limit: row
            .get::<_, Option<i64>>(5)?
            .map(|value| parse_sql_u64(value, 5))
            .transpose()?,
        source: row.get(6)?,
        revision: parse_sql_u64(row.get(7)?, 7)?,
        observed_at_ms: parse_sql_u64(row.get(8)?, 8)?,
    })
}

fn row_to_egress_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<EgressGrantRecord> {
    Ok(EgressGrantRecord {
        grant_id: row.get(0)?,
        workspace_id: row.get(1)?,
        owner_id: row.get(2)?,
        connection_id: row.get(3)?,
        connection_revision: parse_sql_u64(row.get(4)?, 4)?,
        data_class: row.get(5)?,
        operation: row.get(6)?,
        expires_at_ms: row
            .get::<_, Option<i64>>(7)?
            .map(|value| parse_sql_u64(value, 7))
            .transpose()?,
        revision: parse_sql_u64(row.get(8)?, 8)?,
        updated_at_ms: parse_sql_u64(row.get(9)?, 9)?,
        revoked_at_ms: row
            .get::<_, Option<i64>>(10)?
            .map(|value| parse_sql_u64(value, 10))
            .transpose()?,
    })
}

fn parse_sql_u64(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stored integer out of range",
            )),
        )
    })
}

fn ensure_transport_policy_schema(
    connection: &Connection,
) -> Result<(), ConnectionRepositoryError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS transport_link_policies (
             connection_id TEXT PRIMARY KEY NOT NULL,
             connection_revision INTEGER NOT NULL,
             transport_class TEXT NOT NULL,
             peer_static_pubkey_hex TEXT NOT NULL,
             pairing_mode TEXT NOT NULL DEFAULT 'PINNED_IK',
             pairing_expires_at_ms INTEGER,
             regulatory_domain TEXT NOT NULL,
             mtu_bytes INTEGER NOT NULL,
             max_tx_power_dbm INTEGER NOT NULL,
             duty_cycle_ppm INTEGER NOT NULL,
             dwell_time_ms_cap INTEGER NOT NULL,
             tariff_cap_minor_units INTEGER,
             allowed_wire_classes_json TEXT NOT NULL,
             band_freq_khz INTEGER NOT NULL DEFAULT 0,
             tier2_declaration_id TEXT,
             allow_unencrypted_amateur INTEGER NOT NULL DEFAULT 0,
             coax_interlock_confirmed INTEGER NOT NULL DEFAULT 0,
             updated_at_ms INTEGER NOT NULL,
             FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
         );
         CREATE TABLE IF NOT EXISTS transport_airtime_ledger (
             entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
             connection_id TEXT NOT NULL,
             subband_key TEXT NOT NULL,
             tx_started_at_ms INTEGER NOT NULL,
             airtime_ms INTEGER NOT NULL,
             freq_khz INTEGER NOT NULL,
             sf INTEGER NOT NULL,
             bw_khz INTEGER NOT NULL,
             tx_power_dbm INTEGER NOT NULL,
             FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
         );
         CREATE INDEX IF NOT EXISTS transport_airtime_window_idx
             ON transport_airtime_ledger(connection_id, subband_key, tx_started_at_ms);
         CREATE TABLE IF NOT EXISTS transport_tariff_ledger (
             entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
             connection_id TEXT NOT NULL,
             recorded_at_ms INTEGER NOT NULL,
             cost_minor_units INTEGER NOT NULL,
             message_units INTEGER NOT NULL,
             FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
         );
         CREATE INDEX IF NOT EXISTS transport_tariff_window_idx
             ON transport_tariff_ledger(connection_id, recorded_at_ms);",
    )?;

    // Expand-Migrate-Contract forward compatibility for earlier transport_link_policies tables.
    let existing_cols = {
        let mut stmt = connection.prepare("PRAGMA table_info(transport_link_policies)")?;
        let mut rows = stmt.query([])?;
        let mut cols = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            cols.push(name);
        }
        cols
    };
    let migrate_alters = [
        (
            "pairing_mode",
            "ALTER TABLE transport_link_policies ADD COLUMN pairing_mode TEXT NOT NULL DEFAULT 'PINNED_IK'",
        ),
        (
            "pairing_expires_at_ms",
            "ALTER TABLE transport_link_policies ADD COLUMN pairing_expires_at_ms INTEGER",
        ),
        (
            "band_freq_khz",
            "ALTER TABLE transport_link_policies ADD COLUMN band_freq_khz INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "tier2_declaration_id",
            "ALTER TABLE transport_link_policies ADD COLUMN tier2_declaration_id TEXT",
        ),
        (
            "allow_unencrypted_amateur",
            "ALTER TABLE transport_link_policies ADD COLUMN allow_unencrypted_amateur INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "coax_interlock_confirmed",
            "ALTER TABLE transport_link_policies ADD COLUMN coax_interlock_confirmed INTEGER NOT NULL DEFAULT 0",
        ),
    ];
    for (col_name, ddl) in migrate_alters {
        if !existing_cols.iter().any(|c| c == col_name) {
            connection.execute_batch(ddl)?;
        }
    }
    Ok(())
}

fn is_valid_transport_class(transport_class: &str) -> bool {
    matches!(
        transport_class,
        "ble_gatt"
            | "ble_l2cap"
            | "rfcomm"
            | "lora"
            | "rns"
            | "dtn"
            | "sms"
            | "nbiot"
            | "sbd"
            | "serial"
            | "sdr"
    )
}

fn endpoint_scheme(endpoint: &str) -> Option<&str> {
    endpoint.split_once("://").map(|(scheme, _)| scheme)
}

fn is_scheme_compatible_with_transport_class(scheme: &str, transport_class: &str) -> bool {
    matches!(
        (scheme, transport_class),
        ("ble", "ble_gatt" | "ble_l2cap")
            | ("rfcomm", "rfcomm")
            | ("lora", "lora")
            | ("rns", "rns")
            | ("dtn", "dtn")
            | ("sms", "sms")
            | ("coap+nbiot", "nbiot")
            | ("sbd", "sbd")
            | ("serial", "serial")
            | ("sdr", "sdr")
    )
}

fn endpoint_freq_khz(endpoint: &str) -> Option<u32> {
    let (scheme, authority) = endpoint.split_once("://")?;
    if !matches!(scheme, "lora" | "sdr") {
        return None;
    }
    let mut parts: Vec<&str> = authority.split('/').collect();
    if parts.len() < 2 {
        return None;
    }
    parts.pop(); // strip trailing pinned pubkey or "pairing-xx"
    let seg = parts.pop()?;
    if seg.len() >= 6 && seg.bytes().all(|b| b.is_ascii_digit()) {
        seg.parse::<u32>().ok()
    } else {
        None
    }
}

#[inline]
fn eu_etsi_subband(freq_khz: u32) -> Option<&'static str> {
    if (863_000..=865_000).contains(&freq_khz) {
        Some("ETSI_BAND_K")
    } else if (865_001..=868_600).contains(&freq_khz) {
        Some("ETSI_BAND_L")
    } else if (869_400..=869_650).contains(&freq_khz) {
        Some("ETSI_BAND_Q")
    } else {
        None
    }
}

fn is_valid_regulatory_domain(domain: &str) -> bool {
    matches!(
        domain,
        "VN_MIC_AS923_2"
            | "US_FCC_915"
            | "EU_ETSI_868"
            | "US_FCC_PART97_AMATEUR"
            | "ISM_2400"
            | "CELLULAR_CERTIFIED"
            | "SAT_IRIDIUM"
            | "WIRED_SERIAL"
            | "LAB_COAX_ONLY"
    )
}

fn is_part97_amateur(domain: &str, freq_khz: u32) -> bool {
    domain == "US_FCC_PART97_AMATEUR"
        || (144_000..=148_000).contains(&freq_khz)
        || (420_000..=450_000).contains(&freq_khz)
}

fn is_encrypted_wire_class(data_class: &str) -> bool {
    matches!(
        data_class,
        "NOISE_ENCRYPTED" | "ENCRYPTED_DELTA" | "PRIVATE_ARTIFACT" | "CONFIDENTIAL_HANDLE"
    )
}

fn validate_transport_link_policy_input(
    input: &TransportLinkPolicyInput,
    endpoint: &str,
) -> Result<(), ConnectionRepositoryError> {
    if input.connection_id.trim().is_empty()
        || !is_valid_transport_class(&input.transport_class)
        || !is_valid_regulatory_domain(&input.regulatory_domain)
        || input.mtu_bytes == 0
        || input.mtu_bytes > 65_535
        || input.updated_at_ms == 0
        || input.allowed_wire_classes.is_empty()
        || input.allowed_wire_classes.len() > 32
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid transport link policy parameters",
        ));
    }
    let Some(scheme) = endpoint_scheme(endpoint) else {
        return Err(ConnectionRepositoryError::InvalidInput(
            "endpoint missing URI scheme",
        ));
    };
    if !is_scheme_compatible_with_transport_class(scheme, &input.transport_class) {
        return Err(ConnectionRepositoryError::InvalidInput(
            "transport_class does not match endpoint URI scheme",
        ));
    }
    if let Some(uri_freq) = endpoint_freq_khz(endpoint)
        && input.band_freq_khz != uri_freq
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "band_freq_khz does not match endpoint URI frequency",
        ));
    }
    if input
        .allowed_wire_classes
        .iter()
        .any(|c| c.trim().is_empty() || c.len() > MAX_DATA_CLASS_BYTES)
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid allowed_wire_classes entry",
        ));
    }
    match input.pairing_mode {
        PairingMode::PinnedIk => {
            if !is_valid_pinned_pubkey_hex(&input.peer_static_pubkey_hex) {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "PINNED_IK policy requires 32/64-hex peer_static_pubkey_hex",
                ));
            }
            if let Some(ep_key) = endpoint_pinned_pubkey_hex(endpoint) {
                if ep_key != input.peer_static_pubkey_hex {
                    return Err(ConnectionRepositoryError::InvalidInput(
                        "peer_static_pubkey_hex does not match pinned endpoint key",
                    ));
                }
            }
        }
        PairingMode::PairingXx => {
            if !input
                .pairing_expires_at_ms
                .is_some_and(|exp| exp > input.updated_at_ms)
            {
                return Err(ConnectionRepositoryError::InvalidInput(
                    "PAIRING_XX requires future pairing_expires_at_ms",
                ));
            }
        }
    }

    if (matches!(input.transport_class.as_str(), "sms" | "sbd") || matches!(scheme, "sms" | "sbd"))
        && input.tariff_cap_minor_units.is_none()
    {
        return Err(ConnectionRepositoryError::RegulatoryBlocked(
            "metered sms/sbd connections require an explicit tariff_cap_minor_units ceiling",
        ));
    }

    match input.regulatory_domain.as_str() {
        "VN_MIC_AS923_2" => {
            if input.band_freq_khz != 0 && !(920_000..=923_000).contains(&input.band_freq_khz) {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 requires frequency within 920000..=923000 kHz",
                ));
            }
            let tier2 = input
                .tier2_declaration_id
                .as_deref()
                .is_some_and(|d| !d.trim().is_empty());
            if !tier2 && input.max_tx_power_dbm > 14 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 Tier 1 hard-caps TX power at <= 14 dBm (25 mW ERP)",
                ));
            }
            if tier2 && input.max_tx_power_dbm > 25 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 Tier 2 hard-caps TX power at <= 25 dBm (306 mW ERP)",
                ));
            }
            if input.duty_cycle_ppm == 0 || input.duty_cycle_ppm > 10_000 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 enforces <= 1% (10000 ppm) duty cycle",
                ));
            }
        }
        "US_FCC_915" => {
            if input.band_freq_khz != 0 && !(902_000..=928_000).contains(&input.band_freq_khz) {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 requires frequency within 902000..=928000 kHz",
                ));
            }
            if input.dwell_time_ms_cap == 0 || input.dwell_time_ms_cap > 400 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 enforces <= 400 ms per-channel dwell time",
                ));
            }
            if input.max_tx_power_dbm > 30 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 caps conducted TX power at <= 30 dBm",
                ));
            }
        }
        "EU_ETSI_868" => {
            let freq = input.band_freq_khz;
            if (863_000..=865_000).contains(&freq) {
                if input.duty_cycle_ppm == 0
                    || input.duty_cycle_ppm > 1_000
                    || input.max_tx_power_dbm > 14
                {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band K (863-865 MHz) enforces <= 0.1% (1000 ppm) DC and <= 14 dBm",
                    ));
                }
            } else if (865_001..=868_600).contains(&freq) {
                if input.duty_cycle_ppm == 0
                    || input.duty_cycle_ppm > 10_000
                    || input.max_tx_power_dbm > 14
                {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band L/M (865-868.6 MHz) enforces <= 1.0% (10000 ppm) DC and <= 14 dBm",
                    ));
                }
            } else if (869_400..=869_650).contains(&freq) {
                if input.duty_cycle_ppm == 0
                    || input.duty_cycle_ppm > 100_000
                    || input.max_tx_power_dbm > 27
                {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band Q (869.4-869.65 MHz) enforces <= 10% (100000 ppm) DC and <= 27 dBm",
                    ));
                }
            } else {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "EU_ETSI_868 requires frequency inside Band K, Band L/M, or Band Q",
                ));
            }
        }
        "US_FCC_PART97_AMATEUR" => {
            if !input.allow_unencrypted_amateur {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_PART97_AMATEUR requires explicit allow_unencrypted_amateur=true",
                ));
            }
            if input
                .allowed_wire_classes
                .iter()
                .any(|c| is_encrypted_wire_class(c))
            {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "FCC Part 97 forbids encrypted wire classes on amateur bands",
                ));
            }
        }
        "LAB_COAX_ONLY"
            if input.transport_class == "sdr"
                && input.coax_interlock_confirmed
                && input.max_tx_power_dbm > 15 =>
        {
            return Err(ConnectionRepositoryError::RegulatoryBlocked(
                "LAB_COAX_ONLY caps attenuated SDR bench TX at <= 15 dBm",
            ));
        }
        _ => {}
    }

    Ok(())
}

fn write_transport_policy_row(
    tx: &rusqlite::Transaction<'_>,
    input: &TransportLinkPolicyInput,
    effective_rev: u64,
) -> Result<(), ConnectionRepositoryError> {
    let mut classes = input.allowed_wire_classes.clone();
    classes.sort();
    classes.dedup();
    let classes_json = serde_json::to_string(&classes)
        .map_err(|_| ConnectionRepositoryError::InvalidInput("allowed_wire_classes JSON failed"))?;
    tx.execute(
        "INSERT INTO transport_link_policies
            (connection_id, connection_revision, transport_class, peer_static_pubkey_hex,
             pairing_mode, pairing_expires_at_ms, regulatory_domain, mtu_bytes,
             max_tx_power_dbm, duty_cycle_ppm, dwell_time_ms_cap, tariff_cap_minor_units,
             allowed_wire_classes_json, band_freq_khz, tier2_declaration_id,
             allow_unencrypted_amateur, coax_interlock_confirmed, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
         ON CONFLICT(connection_id) DO UPDATE SET
             connection_revision = excluded.connection_revision,
             transport_class = excluded.transport_class,
             peer_static_pubkey_hex = excluded.peer_static_pubkey_hex,
             pairing_mode = excluded.pairing_mode,
             pairing_expires_at_ms = excluded.pairing_expires_at_ms,
             regulatory_domain = excluded.regulatory_domain,
             mtu_bytes = excluded.mtu_bytes,
             max_tx_power_dbm = excluded.max_tx_power_dbm,
             duty_cycle_ppm = excluded.duty_cycle_ppm,
             dwell_time_ms_cap = excluded.dwell_time_ms_cap,
             tariff_cap_minor_units = excluded.tariff_cap_minor_units,
             allowed_wire_classes_json = excluded.allowed_wire_classes_json,
             band_freq_khz = excluded.band_freq_khz,
             tier2_declaration_id = excluded.tier2_declaration_id,
             allow_unencrypted_amateur = excluded.allow_unencrypted_amateur,
             coax_interlock_confirmed = excluded.coax_interlock_confirmed,
             updated_at_ms = excluded.updated_at_ms",
        params![
            input.connection_id,
            i64::try_from(effective_rev)
                .map_err(|_| ConnectionRepositoryError::Conflict("revision out of range"))?,
            input.transport_class,
            input.peer_static_pubkey_hex,
            input.pairing_mode.as_str(),
            input
                .pairing_expires_at_ms
                .map(
                    |v| i64::try_from(v).map_err(|_| ConnectionRepositoryError::InvalidInput(
                        "pairing expiry out of range"
                    ))
                )
                .transpose()?,
            input.regulatory_domain,
            i64::from(input.mtu_bytes),
            i64::from(input.max_tx_power_dbm),
            i64::from(input.duty_cycle_ppm),
            i64::from(input.dwell_time_ms_cap),
            input
                .tariff_cap_minor_units
                .map(
                    |v| i64::try_from(v).map_err(|_| ConnectionRepositoryError::InvalidInput(
                        "tariff cap out of range"
                    ))
                )
                .transpose()?,
            classes_json,
            i64::from(input.band_freq_khz),
            input.tier2_declaration_id,
            i64::from(input.allow_unencrypted_amateur),
            i64::from(input.coax_interlock_confirmed),
            i64::try_from(input.updated_at_ms)
                .map_err(|_| ConnectionRepositoryError::InvalidInput("timestamp out of range"))?,
        ],
    )?;
    Ok(())
}

fn row_to_transport_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransportLinkPolicyRecord> {
    let classes_json: String = row.get(12)?;
    let allowed_wire_classes: Vec<String> = serde_json::from_str(&classes_json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(12, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let pairing_raw: String = row.get(4)?;
    let pairing_mode = PairingMode::parse(&pairing_raw).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid pairing_mode",
            )),
        )
    })?;
    Ok(TransportLinkPolicyRecord {
        connection_id: row.get(0)?,
        connection_revision: parse_sql_u64(row.get(1)?, 1)?,
        transport_class: row.get(2)?,
        peer_static_pubkey_hex: row.get(3)?,
        pairing_mode,
        pairing_expires_at_ms: row
            .get::<_, Option<i64>>(5)?
            .map(|v| parse_sql_u64(v, 5))
            .transpose()?,
        regulatory_domain: row.get(6)?,
        mtu_bytes: u32::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
        max_tx_power_dbm: i32::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
        duty_cycle_ppm: u32::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
        dwell_time_ms_cap: u32::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
        tariff_cap_minor_units: row
            .get::<_, Option<i64>>(11)?
            .map(|v| parse_sql_u64(v, 11))
            .transpose()?,
        allowed_wire_classes,
        band_freq_khz: u32::try_from(row.get::<_, i64>(13)?).unwrap_or(0),
        tier2_declaration_id: row.get(14)?,
        allow_unencrypted_amateur: row.get::<_, i64>(15)? == 1,
        coax_interlock_confirmed: row.get::<_, i64>(16)? == 1,
        updated_at_ms: parse_sql_u64(row.get(17)?, 17)?,
    })
}

fn resolve_regulatory_airtime_window(
    policy: &TransportLinkPolicyRecord,
    freq_khz: u32,
    sf: u8,
    bw_khz: u32,
    tx_power_dbm: i32,
    requested_airtime_ms: u64,
) -> Result<(String, u64, Option<u64>), ConnectionRepositoryError> {
    match policy.regulatory_domain.as_str() {
        "VN_MIC_AS923_2" => {
            if !(920_000..=923_000).contains(&freq_khz) {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 frequency must stay within 920000..=923000 kHz",
                ));
            }
            let tier2 = policy
                .tier2_declaration_id
                .as_deref()
                .is_some_and(|d| !d.trim().is_empty());
            let power_cap = if tier2 { 25 } else { 14 };
            if tx_power_dbm > power_cap {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "VN_MIC_AS923_2 per-TX power exceeds Tier 1 (14 dBm) / Tier 2 (25 dBm) cap",
                ));
            }
            let cap_ms = (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(10_000))) / 1_000_000;
            Ok(("AS923_2".to_string(), 3_600_000, Some(cap_ms)))
        }
        "US_FCC_915" => {
            if !(902_000..=928_000).contains(&freq_khz) {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 frequency must stay within 902000..=928000 kHz",
                ));
            }
            if tx_power_dbm > 30 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 caps per-TX conducted power at <= 30 dBm",
                ));
            }
            if bw_khz <= 125 && sf >= 11 {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 hard-blocks SF11 and SF12 at 125 kHz (>400 ms FCC dwell violation)",
                ));
            }
            let dwell_cap = u64::from(policy.dwell_time_ms_cap.min(400));
            if requested_airtime_ms > dwell_cap {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "US_FCC_915 packet airtime exceeds 400 ms dwell cap",
                ));
            }
            Ok((format!("FCC_CH_{freq_khz}"), 20_000, Some(dwell_cap)))
        }
        "EU_ETSI_868" => {
            if policy.band_freq_khz != 0
                && eu_etsi_subband(freq_khz) != eu_etsi_subband(policy.band_freq_khz)
            {
                return Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "EU_ETSI_868 TX frequency crossed outside provisioned policy subband",
                ));
            }
            if (863_000..=865_000).contains(&freq_khz) {
                if tx_power_dbm > 14 {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band K (863-865 MHz) caps TX power at <= 14 dBm",
                    ));
                }
                let cap_ms =
                    (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(1_000))) / 1_000_000;
                Ok(("ETSI_BAND_K".to_string(), 3_600_000, Some(cap_ms)))
            } else if (865_001..=868_600).contains(&freq_khz) {
                if tx_power_dbm > 14 {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band L/M (865-868.6 MHz) caps TX power at <= 14 dBm",
                    ));
                }
                let cap_ms =
                    (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(10_000))) / 1_000_000;
                Ok(("ETSI_BAND_L".to_string(), 3_600_000, Some(cap_ms)))
            } else if (869_400..=869_650).contains(&freq_khz) {
                if tx_power_dbm > 27 {
                    return Err(ConnectionRepositoryError::RegulatoryBlocked(
                        "EU_ETSI_868 Band Q (869.4-869.65 MHz) caps TX power at <= 27 dBm",
                    ));
                }
                let cap_ms =
                    (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(100_000))) / 1_000_000;
                Ok(("ETSI_BAND_Q".to_string(), 3_600_000, Some(cap_ms)))
            } else {
                Err(ConnectionRepositoryError::RegulatoryBlocked(
                    "EU_ETSI_868 frequency outside Bands K/L/M/Q",
                ))
            }
        }
        _ => Ok((policy.regulatory_domain.clone(), 3_600_000, None)),
    }
}

fn ensure_provider_connection_pool_columns(
    connection: &Connection,
) -> Result<(), ConnectionRepositoryError> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = connection.prepare("PRAGMA table_info(provider_connections)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            existing.insert(name);
        }
    }
    let migrations: [(&str, &str); 9] = [
        (
            "auth_mode",
            "ALTER TABLE provider_connections ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'api_key'",
        ),
        (
            "pool_group",
            "ALTER TABLE provider_connections ADD COLUMN pool_group TEXT NOT NULL DEFAULT 'default'",
        ),
        (
            "priority",
            "ALTER TABLE provider_connections ADD COLUMN priority INTEGER NOT NULL DEFAULT 100",
        ),
        (
            "token_generation",
            "ALTER TABLE provider_connections ADD COLUMN token_generation INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "health_state",
            "ALTER TABLE provider_connections ADD COLUMN health_state TEXT NOT NULL DEFAULT 'active'",
        ),
        (
            "expires_at_ms",
            "ALTER TABLE provider_connections ADD COLUMN expires_at_ms INTEGER",
        ),
        (
            "cooldown_until_ms",
            "ALTER TABLE provider_connections ADD COLUMN cooldown_until_ms INTEGER",
        ),
        (
            "failure_tier",
            "ALTER TABLE provider_connections ADD COLUMN failure_tier TEXT",
        ),
        (
            "egress_proxy_url",
            "ALTER TABLE provider_connections ADD COLUMN egress_proxy_url TEXT",
        ),
    ];
    for (col, ddl) in migrations {
        if !existing.contains(col) {
            connection.execute_batch(ddl)?;
        }
    }
    Ok(())
}

pub fn validate_egress_proxy_url(proxy_url: &str) -> Result<(), ConnectionRepositoryError> {
    if proxy_url.is_empty()
        || proxy_url.len() > MAX_ENDPOINT_BYTES
        || proxy_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || proxy_url.contains('?')
        || proxy_url.contains('#')
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "invalid egress_proxy_url",
        ));
    }
    let Some((scheme, authority)) = proxy_url.split_once("://") else {
        return Err(ConnectionRepositoryError::InvalidInput(
            "egress_proxy_url requires scheme",
        ));
    };
    if !matches!(scheme, "http" | "https" | "socks5" | "socks5h")
        || authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('\\')
    {
        return Err(ConnectionRepositoryError::InvalidInput(
            "egress_proxy_url scheme, path, or credentials not allowed",
        ));
    }
    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return Err(ConnectionRepositoryError::InvalidInput(
                "egress_proxy_url malformed IPv6 literal",
            ));
        };
        if ipv6.is_empty() {
            return Err(ConnectionRepositoryError::InvalidInput(
                "egress_proxy_url empty IPv6 host",
            ));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ConnectionRepositoryError::InvalidInput(
                "egress_proxy_url malformed IPv6 port",
            ));
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(ConnectionRepositoryError::InvalidInput(
                "egress_proxy_url unbracketed IPv6 literal",
            ));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(ConnectionRepositoryError::InvalidInput(
            "egress_proxy_url host missing",
        ));
    }
    if let Some(port_str) = port_opt {
        let port: u16 = port_str.parse().map_err(|_| {
            ConnectionRepositoryError::InvalidInput("egress_proxy_url invalid port")
        })?;
        if port == 0 {
            return Err(ConnectionRepositoryError::InvalidInput(
                "egress_proxy_url port must be non-zero",
            ));
        }
    }
    Ok(())
}

fn row_to_pool_meta(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionPoolMetadata> {
    Ok(ConnectionPoolMetadata {
        connection_id: row.get(0)?,
        auth_mode: row.get(1)?,
        pool_group: row.get(2)?,
        priority: row.get(3)?,
        token_generation: parse_sql_u64(row.get(4)?, 4)?,
        health_state: row.get(5)?,
        expires_at_ms: row
            .get::<_, Option<i64>>(6)?
            .map(|v| parse_sql_u64(v, 6))
            .transpose()?,
        cooldown_until_ms: row
            .get::<_, Option<i64>>(7)?
            .map(|v| parse_sql_u64(v, 7))
            .transpose()?,
        failure_tier: row.get(8)?,
        egress_proxy_url: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn connections_and_manual_models_are_revisioned_and_secret_opaque() {
        let dir = tempdir().unwrap();
        let mut repository = ConnectionRepository::open(dir.path().join("state.db")).unwrap();
        let connection = repository
            .upsert_connection(
                "local",
                "openai-compatible",
                "http://127.0.0.1:8080/v1",
                "chat-completions",
                Some("windows-credential:local-token"),
                true,
                None,
                1_700_000_000_000,
            )
            .unwrap();
        assert_eq!(connection.revision, 1);
        assert_eq!(
            connection.secret_ref.as_deref(),
            Some("windows-credential:local-token")
        );
        let oauth_connection = repository
            .upsert_connection(
                "oauth",
                "mcp",
                "https://mcp.example.test",
                "mcp",
                Some("os-keyring:mcp-oauth:abc123"),
                true,
                None,
                1_700_000_000_001,
            )
            .unwrap();
        assert_eq!(
            oauth_connection.secret_ref.as_deref(),
            Some("os-keyring:mcp-oauth:abc123")
        );
        assert!(
            repository
                .upsert_connection(
                    "invalid-keyring",
                    "mcp",
                    "https://mcp.example.test",
                    "mcp",
                    Some("os-keyring:"),
                    true,
                    None,
                    1_700_000_000_002,
                )
                .is_err()
        );
        let model = repository
            .upsert_model(
                "local",
                "local-model",
                Some("text"),
                &["text-generation".to_string(), "text-generation".to_string()],
                Some(8192),
                Some(1024),
                "manual",
                None,
                1_700_000_000_001,
            )
            .unwrap();
        assert_eq!(model.capabilities, vec!["text-generation"]);
        assert!(
            repository
                .upsert_model(
                    "local",
                    "local-model",
                    None,
                    &[],
                    Some(4096),
                    None,
                    "manual",
                    None,
                    1_700_000_000_002,
                )
                .is_err()
        );
        assert_eq!(repository.list_models("local").unwrap().len(), 1);
        assert!(
            repository
                .remove_model("local", "local-model", model.revision)
                .unwrap()
        );
        assert!(repository.list_models("local").unwrap().is_empty());
        assert!(
            !repository
                .remove_model("local", "local-model", model.revision)
                .unwrap()
        );
    }

    #[test]
    fn endpoint_validation_rejects_credentials_and_unsafe_schemes() {
        assert!(validate_endpoint("https://user:pass@example.com").is_err());
        assert!(validate_endpoint("file:///tmp/provider").is_err());
        assert!(validate_endpoint("https://example.com/v1").is_ok());
        assert!(validate_endpoint("http://example.com/v1").is_err());
    }

    #[test]
    fn egress_grants_bind_to_connection_revision_and_revoke() {
        let dir = tempdir().unwrap();
        let mut repository = ConnectionRepository::open(dir.path().join("state.db")).unwrap();
        repository
            .upsert_connection(
                "local",
                "openai-compatible",
                "http://127.0.0.1:8080/v1",
                "chat-completions",
                None,
                true,
                None,
                1_700_000_000_000,
            )
            .unwrap();
        let grant = repository
            .grant_egress(
                "default",
                "local-profile",
                "grant-1",
                "local",
                "PROJECT_TEXT",
                "foreground_inference",
                Some(1_800_000_000_000),
                None,
                1_700_000_000_001,
            )
            .unwrap();
        assert_eq!(grant.revision, 1);
        assert_eq!(grant.workspace_id, "default");
        assert_eq!(grant.owner_id, "local-profile");
        assert!(
            repository
                .egress_allowed(
                    "default",
                    "local-profile",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_002
                )
                .unwrap()
        );
        repository
            .upsert_connection(
                "local",
                "openai-compatible",
                "http://127.0.0.1:8081/v1",
                "chat-completions",
                None,
                true,
                Some(1),
                1_700_000_000_003,
            )
            .unwrap();
        assert!(
            !repository
                .egress_allowed(
                    "default",
                    "local-profile",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_004
                )
                .unwrap()
        );
        let revoked = repository
            .revoke_egress("default", "local-profile", "grant-1", 1, 1_700_000_000_005)
            .unwrap();
        assert_eq!(revoked.revision, 2);
        assert!(revoked.revoked_at_ms.is_some());
    }

    #[test]
    fn egress_grants_isolated_by_workspace_and_owner() {
        let dir = tempdir().unwrap();
        let mut repository = ConnectionRepository::open(dir.path().join("state.db")).unwrap();
        repository
            .upsert_connection(
                "local",
                "openai-compatible",
                "http://127.0.0.1:8080/v1",
                "chat-completions",
                None,
                true,
                None,
                1_700_000_000_000,
            )
            .unwrap();

        // Grant in ws-a for user-a
        let grant_a = repository
            .grant_egress(
                "ws-a",
                "user-a",
                "grant-a",
                "local",
                "PROJECT_TEXT",
                "foreground_inference",
                Some(1_800_000_000_000),
                None,
                1_700_000_000_001,
            )
            .unwrap();
        assert_eq!(grant_a.revision, 1);

        // ws-a / user-a is allowed
        assert!(
            repository
                .egress_allowed(
                    "ws-a",
                    "user-a",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_002
                )
                .unwrap()
        );

        // Isolation: different workspace or different owner must be denied
        assert!(
            !repository
                .egress_allowed(
                    "ws-b",
                    "user-a",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_002
                )
                .unwrap()
        );
        assert!(
            !repository
                .egress_allowed(
                    "ws-a",
                    "user-b",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_002
                )
                .unwrap()
        );
        assert!(
            !repository
                .egress_allowed(
                    "ws-b",
                    "user-b",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_002
                )
                .unwrap()
        );

        // Cross-workspace revocation fails
        assert!(
            repository
                .revoke_egress("ws-b", "user-a", "grant-a", 1, 1_700_000_000_003)
                .is_err()
        );

        // Grant in ws-b for user-b has independent revision
        let grant_b = repository
            .grant_egress(
                "ws-b",
                "user-b",
                "grant-b",
                "local",
                "PROJECT_TEXT",
                "foreground_inference",
                Some(1_800_000_000_000),
                None,
                1_700_000_000_004,
            )
            .unwrap();
        assert_eq!(grant_b.revision, 1);

        // Revoke grant-a in ws-a
        let revoked_a = repository
            .revoke_egress("ws-a", "user-a", "grant-a", 1, 1_700_000_000_005)
            .unwrap();
        assert_eq!(revoked_a.revision, 2);

        // ws-a is now denied, but ws-b remains permitted
        assert!(
            !repository
                .egress_allowed(
                    "ws-a",
                    "user-a",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_006
                )
                .unwrap()
        );
        assert!(
            repository
                .egress_allowed(
                    "ws-b",
                    "user-b",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_006
                )
                .unwrap()
        );
    }

    #[test]
    fn egress_grants_table_migrates_when_workspace_id_is_missing() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy.db");

        // Manually create database with legacy table schema (no workspace_id / owner_id)
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE provider_connections (
                     connection_id TEXT PRIMARY KEY NOT NULL,
                     provider_kind TEXT NOT NULL,
                     endpoint TEXT NOT NULL,
                     protocol TEXT NOT NULL,
                     secret_ref TEXT,
                     enabled INTEGER NOT NULL,
                     revision INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE connection_egress_grants (
                     grant_id TEXT PRIMARY KEY NOT NULL,
                     connection_id TEXT NOT NULL,
                     connection_revision INTEGER NOT NULL,
                     data_class TEXT NOT NULL,
                     operation TEXT NOT NULL,
                     expires_at_ms INTEGER,
                     revision INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL,
                     revoked_at_ms INTEGER,
                     UNIQUE(connection_id, data_class, operation),
                     FOREIGN KEY (connection_id) REFERENCES provider_connections(connection_id)
                 );
                 INSERT INTO provider_connections VALUES
                     ('local', 'openai-compatible', 'http://127.0.0.1:8080/v1', 'chat-completions', NULL, 1, 1, 1700000000000);
                 INSERT INTO connection_egress_grants VALUES
                     ('legacy-grant', 'local', 1, 'PROJECT_TEXT', 'foreground_inference', 1800000000000, 1, 1700000000000, NULL);",
            ).unwrap();
        }

        // Open repository which should perform the migration
        let repository = ConnectionRepository::open(&db_path).unwrap();
        let grant = repository
            .get_egress_grant(
                "default",
                "local-profile",
                "local",
                "PROJECT_TEXT",
                "foreground_inference",
            )
            .unwrap()
            .expect("legacy grant should be migrated");

        assert_eq!(grant.grant_id, "legacy-grant");
        assert_eq!(grant.workspace_id, "default");
        assert_eq!(grant.owner_id, "local-profile");

        assert!(
            repository
                .egress_allowed(
                    "default",
                    "local-profile",
                    "local",
                    "PROJECT_TEXT",
                    "foreground_inference",
                    1_700_000_000_001
                )
                .unwrap()
        );
    }

    #[test]
    fn beyond_internet_uris_require_pinned_pubkey_unless_pairing_xx_enrolled() {
        let valid_key_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let valid_key_32 = "0123456789abcdef0123456789abcdef";

        for ok_uri in [
            format!("ble://ae150001-6a5e-4f3b-9e2c-0001ae150001/{valid_key_64}"),
            format!("rfcomm://00:11:22:33:44:55/3/{valid_key_64}"),
            format!("lora://vn-as923-2/921400/{valid_key_64}"),
            format!("rns://{valid_key_32}"),
            format!("rns://rnode0/{valid_key_64}"),
            format!("dtn://ipn/42.1/{valid_key_64}"),
            format!("sms://+84901234567/{valid_key_64}"),
            format!("coap+nbiot://nidd-peer-01/{valid_key_64}"),
            format!("sbd://300234063904190/{valid_key_64}"),
            format!("serial://COM7/115200/{valid_key_64}"),
            format!("sdr://rtlsdr/rx-only/921400/{valid_key_64}"),
        ] {
            assert!(
                validate_endpoint(&ok_uri).is_ok(),
                "expected valid URI: {ok_uri}"
            );
        }

        for bad_uri in [
            "ble://ae150001-6a5e-4f3b-9e2c-0001ae150001",
            "rfcomm://00:11:22:33:44:55/3",
            "lora://vn-as923-2/921400",
            "lora://vn-as923-2/921400/pairing-xx",
            "lora://vn-as923-2/921400/not-hex",
            "rns://short",
            "dtn://ipn/42.1",
            "sms://+84901234567",
            "coap+nbiot://nidd-peer-01",
            "sbd://300234063904190",
            "serial://COM7/115200",
            "sdr://rtlsdr/rx-only/921400",
        ] {
            assert!(
                validate_endpoint(bad_uri).is_err(),
                "unpinned URI must be denied: {bad_uri}"
            );
        }

        // PAIRING_XX enrollment allows transient pairing and finalizes into pinned IK with revision bump.
        let dir = tempdir().unwrap();
        let mut repo = ConnectionRepository::open(dir.path().join("pair.db")).unwrap();
        let (conn, pol) = repo
            .enroll_pairing_xx_connection(
                "ble-pair",
                "ble-gatt",
                "ble://ae150001-6a5e-4f3b-9e2c-0001ae150001/pairing-xx",
                "aegis-aip2-noise-xx",
                Some("keychain:aegis-node-static"),
                "op-approval-001",
                1_700_000_060_000,
                TransportLinkPolicyInput {
                    connection_id: "ble-pair".to_string(),
                    transport_class: "ble_gatt".to_string(),
                    peer_static_pubkey_hex: String::new(),
                    pairing_mode: PairingMode::PairingXx,
                    pairing_expires_at_ms: Some(1_700_000_060_000),
                    regulatory_domain: "ISM_2400".to_string(),
                    mtu_bytes: 244,
                    max_tx_power_dbm: 4,
                    duty_cycle_ppm: 1_000_000,
                    dwell_time_ms_cap: 0,
                    tariff_cap_minor_units: None,
                    allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                    band_freq_khz: 2_402_000,
                    tier2_declaration_id: None,
                    allow_unencrypted_amateur: false,
                    coax_interlock_confirmed: false,
                    expected_connection_revision: 1,
                    updated_at_ms: 1_700_000_000_000,
                },
            )
            .unwrap();
        assert_eq!(conn.revision, 1);
        assert_eq!(pol.pairing_mode, PairingMode::PairingXx);
        repo.grant_egress(
            "ws",
            "owner",
            "g-pair",
            "ble-pair",
            "HANDLE_DELTA",
            "pair",
            None,
            None,
            1_700_000_000_001,
        )
        .unwrap();
        assert!(
            repo.egress_allowed(
                "ws",
                "owner",
                "ble-pair",
                "HANDLE_DELTA",
                "pair",
                1_700_000_000_002
            )
            .unwrap()
        );
        // Expired PAIRING_XX fails closed
        assert!(
            !repo
                .egress_allowed(
                    "ws",
                    "owner",
                    "ble-pair",
                    "HANDLE_DELTA",
                    "pair",
                    1_700_000_060_001
                )
                .unwrap()
        );

        // Finalizing pin bumps revision (2), invalidating prior grant g-pair!
        let (pinned_conn, pinned_pol) = repo
            .finalize_pairing_xx_pin(
                "ble-pair",
                &format!("ble://ae150001-6a5e-4f3b-9e2c-0001ae150001/{valid_key_64}"),
                valid_key_64,
                1,
                1_700_000_010_000,
            )
            .unwrap();
        assert_eq!(pinned_conn.revision, 2);
        assert_eq!(pinned_pol.pairing_mode, PairingMode::PinnedIk);
        assert!(
            !repo
                .egress_allowed(
                    "ws",
                    "owner",
                    "ble-pair",
                    "HANDLE_DELTA",
                    "pair",
                    1_700_000_010_001
                )
                .unwrap()
        );
    }

    #[test]
    fn transport_policy_governors_persist_and_enforce_vn_fcc_etsi_part97_sdr_and_tariffs() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("gov.db");
        let peer_hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let now = 1_700_000_000_000u64;

        {
            let mut repo = ConnectionRepository::open(&db_path).unwrap();
            // 1. Vietnam MIC AS923-2 Tier 1: >14 dBm rejected, 1% DC persisted across restart
            let vn_uri = format!("lora://vn-as923-2/921400/{peer_hex}");
            repo.upsert_connection(
                "vn-lora",
                "lora-rnode",
                &vn_uri,
                "aegis-aip2-bin",
                None,
                true,
                None,
                now,
            )
            .unwrap();
            assert!(
                repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                    connection_id: "vn-lora".to_string(),
                    transport_class: "lora".to_string(),
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    pairing_mode: PairingMode::PinnedIk,
                    pairing_expires_at_ms: None,
                    regulatory_domain: "VN_MIC_AS923_2".to_string(),
                    mtu_bytes: 115,
                    max_tx_power_dbm: 20, // Illegal without Tier 2 declaration
                    duty_cycle_ppm: 10_000,
                    dwell_time_ms_cap: 0,
                    tariff_cap_minor_units: None,
                    allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                    band_freq_khz: 921_400,
                    tier2_declaration_id: None,
                    allow_unencrypted_amateur: false,
                    coax_interlock_confirmed: false,
                    expected_connection_revision: 1,
                    updated_at_ms: now,
                })
                .is_err()
            );
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "vn-lora".to_string(),
                transport_class: "lora".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "VN_MIC_AS923_2".to_string(),
                mtu_bytes: 115,
                max_tx_power_dbm: 14,
                duty_cycle_ppm: 10_000, // 1% -> 36,000 ms/hr
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 921_400,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-vn",
                "vn-lora",
                "HANDLE_DELTA",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();

            // Consume 35,800 ms airtime inside 36,000 ms budget (passes)
            let receipt = repo
                .admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "vn-lora".to_string(),
                    destination_endpoint: vn_uri.clone(),
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 35_800,
                    freq_khz: 921_400,
                    sf: 9,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 100,
                })
                .unwrap();
            assert_eq!(receipt.remaining_airtime_ms, Some(200));
            assert_eq!(receipt.connection_revision, 1);
            assert_eq!(receipt.data_class, "HANDLE_DELTA");

            // Destination endpoint mismatch, peer key substitution, stale revision, and disallowed data class MUST fail closed
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "vn-lora".to_string(),
                    destination_endpoint: format!("lora://vn-as923-2/921400/{}", "f".repeat(64)),
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 10,
                    freq_khz: 921_400,
                    sf: 9,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 110,
                }),
                Err(ConnectionRepositoryError::PermissionDenied)
            ));
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "vn-lora".to_string(),
                    destination_endpoint: vn_uri.clone(),
                    peer_static_pubkey_hex: "f".repeat(64),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 10,
                    freq_khz: 921_400,
                    sf: 9,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 115,
                }),
                Err(ConnectionRepositoryError::PermissionDenied)
            ));
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "vn-lora".to_string(),
                    destination_endpoint: vn_uri.clone(),
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 2,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 10,
                    freq_khz: 921_400,
                    sf: 9,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 120,
                }),
                Err(ConnectionRepositoryError::Conflict(_))
            ));
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "vn-lora".to_string(),
                    destination_endpoint: vn_uri,
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "PROJECT_RAW_SOURCE".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 10,
                    freq_khz: 921_400,
                    sf: 9,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 125,
                }),
                Err(ConnectionRepositoryError::PermissionDenied)
            ));

            // Blocked for PROJECT_RAW_SOURCE (not in allowed_wire_classes)
            assert!(
                !repo
                    .egress_allowed("ws", "op", "vn-lora", "PROJECT_RAW_SOURCE", "tx", now + 200)
                    .unwrap()
            );

            // 2. US FCC 915: hard-blocks SF11/SF12 @ 125 kHz and >400ms dwell
            let fcc_uri = format!("lora://us-fcc-915/903900/{peer_hex}");
            repo.upsert_connection(
                "fcc-lora",
                "lora-rnode",
                &fcc_uri,
                "aegis-aip2-bin",
                None,
                true,
                None,
                now,
            )
            .unwrap();
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "fcc-lora".to_string(),
                transport_class: "lora".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "US_FCC_915".to_string(),
                mtu_bytes: 222,
                max_tx_power_dbm: 20,
                duty_cycle_ppm: 1_000_000,
                dwell_time_ms_cap: 400,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 903_900,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-fcc",
                "fcc-lora",
                "HANDLE_DELTA",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "fcc-lora".to_string(),
                    destination_endpoint: fcc_uri,
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 100,
                    freq_khz: 903_900,
                    sf: 11,
                    bw_khz: 125,
                    tx_power_dbm: 14,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 200,
                }),
                Err(ConnectionRepositoryError::RegulatoryBlocked(_))
            ));

            // 3. EU ETSI 868 Band K (0.1% = 3,600 ms/hr) vs Band Q (10% = 360,000 ms/hr)
            let eu_uri = format!("lora://eu-868-k/863500/{peer_hex}");
            repo.upsert_connection(
                "eu-lora",
                "lora-rnode",
                &eu_uri,
                "aegis-aip2-bin",
                None,
                true,
                None,
                now,
            )
            .unwrap();
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "eu-lora".to_string(),
                transport_class: "lora".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "EU_ETSI_868".to_string(),
                mtu_bytes: 115,
                max_tx_power_dbm: 14,
                duty_cycle_ppm: 1_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 863_500,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-eu",
                "eu-lora",
                "HANDLE_DELTA",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();
            assert_eq!(
                repo.remaining_airtime_budget_ms("eu-lora", 863_500, now + 2)
                    .unwrap(),
                Some(3_600)
            );

            // 4. FCC Part 97 no-encryption rule
            let ham_uri = format!("serial://ttyUSB0/9600/{peer_hex}");
            repo.upsert_connection(
                "ham-aprs",
                "serial",
                &ham_uri,
                "ax25-clear",
                None,
                true,
                None,
                now,
            )
            .unwrap();
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "ham-aprs".to_string(),
                transport_class: "serial".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "US_FCC_PART97_AMATEUR".to_string(),
                mtu_bytes: 200,
                max_tx_power_dbm: 30,
                duty_cycle_ppm: 1_000_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["CLEARTEXT_TELEMETRY".to_string()],
                band_freq_khz: 144_390,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: true,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-ham",
                "ham-aprs",
                "CLEARTEXT_TELEMETRY",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "ham-aprs".to_string(),
                    destination_endpoint: ham_uri,
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "CLEARTEXT_TELEMETRY".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 50,
                    freq_khz: 144_390,
                    sf: 7,
                    bw_khz: 125,
                    tx_power_dbm: 20,
                    encrypted: true, // Illegal on Part 97!
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 100,
                }),
                Err(ConnectionRepositoryError::RegulatoryBlocked(_))
            ));

            // 5. SDR RX-only default blocks TX unless LAB_COAX_ONLY + coax interlock + attenuated-tx
            let sdr_rx = format!("sdr://rtlsdr/rx-only/921400/{peer_hex}");
            repo.upsert_connection("sdr-rx", "sdr", &sdr_rx, "soapy-ipc", None, true, None, now)
                .unwrap();
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "sdr-rx".to_string(),
                transport_class: "sdr".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "VN_MIC_AS923_2".to_string(),
                mtu_bytes: 255,
                max_tx_power_dbm: 0,
                duty_cycle_ppm: 10_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 921_400,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-sdr",
                "sdr-rx",
                "HANDLE_DELTA",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "sdr-rx".to_string(),
                    destination_endpoint: sdr_rx,
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 16,
                    freq_khz: 921_400,
                    sf: 7,
                    bw_khz: 125,
                    tx_power_dbm: 0,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 100,
                }),
                Err(ConnectionRepositoryError::RegulatoryBlocked(_))
            ));

            // 6. SBD / SMS minor-currency tariff cap
            let sbd_uri = format!("sbd://300234063904190/{peer_hex}");
            repo.upsert_connection(
                "sat-sbd",
                "iridium-sbd",
                &sbd_uri,
                "aegis-aip2-bin",
                None,
                true,
                None,
                now,
            )
            .unwrap();
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "sat-sbd".to_string(),
                transport_class: "sbd".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "SAT_IRIDIUM".to_string(),
                mtu_bytes: 270,
                max_tx_power_dbm: 32,
                duty_cycle_ppm: 1_000_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: Some(25), // 25 cents ceiling
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 1_621_000,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            })
            .unwrap();
            repo.grant_egress(
                "ws",
                "op",
                "g-sbd",
                "sat-sbd",
                "HANDLE_DELTA",
                "tx",
                None,
                None,
                now + 1,
            )
            .unwrap();
            repo.admit_transport_tx(&TransportTxRequest {
                workspace_id: "ws".to_string(),
                owner_id: "op".to_string(),
                connection_id: "sat-sbd".to_string(),
                destination_endpoint: sbd_uri,
                peer_static_pubkey_hex: peer_hex.to_string(),
                expected_connection_revision: 1,
                data_class: "HANDLE_DELTA".to_string(),
                operation: "tx".to_string(),
                airtime_ms: 0,
                freq_khz: 1_621_000,
                sf: 7,
                bw_khz: 125,
                tx_power_dbm: 32,
                encrypted: true,
                cost_minor_units: 20,
                message_units: 1,
                now_ms: now + 100,
            })
            .unwrap();
        }

        // Reopen database cleanly: verify persisted airtime & tariff caps fail closed across restart!
        let mut reopened = ConnectionRepository::open(&db_path).unwrap();
        let vn_uri_reopened = format!("lora://vn-as923-2/921400/{peer_hex}");
        let sbd_uri_reopened = format!("sbd://300234063904190/{peer_hex}");
        assert_eq!(
            reopened
                .remaining_airtime_budget_ms("vn-lora", 921_400, now + 500)
                .unwrap(),
            Some(200)
        );
        assert!(matches!(
            reopened.admit_transport_tx(&TransportTxRequest {
                workspace_id: "ws".to_string(),
                owner_id: "op".to_string(),
                connection_id: "vn-lora".to_string(),
                destination_endpoint: vn_uri_reopened.clone(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                expected_connection_revision: 1,
                data_class: "HANDLE_DELTA".to_string(),
                operation: "tx".to_string(),
                airtime_ms: 500, // 35,800 + 500 > 36,000 -> MUST FAIL CLOSED
                freq_khz: 921_400,
                sf: 9,
                bw_khz: 125,
                tx_power_dbm: 14,
                encrypted: true,
                cost_minor_units: 0,
                message_units: 1,
                now_ms: now + 500,
            }),
            Err(ConnectionRepositoryError::BudgetExceeded(_))
        ));
        assert_eq!(
            reopened
                .remaining_tariff_budget_minor_units("sat-sbd")
                .unwrap(),
            Some(5)
        );
        assert!(matches!(
            reopened.admit_transport_tx(&TransportTxRequest {
                workspace_id: "ws".to_string(),
                owner_id: "op".to_string(),
                connection_id: "sat-sbd".to_string(),
                destination_endpoint: sbd_uri_reopened,
                peer_static_pubkey_hex: peer_hex.to_string(),
                expected_connection_revision: 1,
                data_class: "HANDLE_DELTA".to_string(),
                operation: "tx".to_string(),
                airtime_ms: 0,
                freq_khz: 1_621_000,
                sf: 7,
                bw_khz: 125,
                tx_power_dbm: 32,
                encrypted: true,
                cost_minor_units: 10, // 20 + 10 > 25 -> MUST FAIL CLOSED
                message_units: 1,
                now_ms: now + 500,
            }),
            Err(ConnectionRepositoryError::BudgetExceeded(_))
        ));

        // Mutating policy bumps provider_connections.revision and invalidates prior egress grant!
        reopened
            .upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "vn-lora".to_string(),
                transport_class: "lora".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "VN_MIC_AS923_2".to_string(),
                mtu_bytes: 115,
                max_tx_power_dbm: 12, // tightened power cap
                duty_cycle_ppm: 10_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 921_400,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now + 600,
            })
            .unwrap();
        assert!(
            !reopened
                .egress_allowed("ws", "op", "vn-lora", "HANDLE_DELTA", "tx", now + 601)
                .unwrap()
        );
        assert!(matches!(
            reopened.admit_transport_tx(&TransportTxRequest {
                workspace_id: "ws".to_string(),
                owner_id: "op".to_string(),
                connection_id: "vn-lora".to_string(),
                destination_endpoint: vn_uri_reopened,
                peer_static_pubkey_hex: peer_hex.to_string(),
                expected_connection_revision: 2,
                data_class: "HANDLE_DELTA".to_string(),
                operation: "tx".to_string(),
                airtime_ms: 10,
                freq_khz: 921_400,
                sf: 9,
                bw_khz: 125,
                tx_power_dbm: 12,
                encrypted: true,
                cost_minor_units: 0,
                message_units: 1,
                now_ms: now + 602,
            }),
            Err(ConnectionRepositoryError::PermissionDenied)
        ));
    }

    #[test]
    fn transport_class_uri_scheme_binding_and_subband_tx_power_caps_fail_closed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("blockers.db");
        let mut repo = ConnectionRepository::open(&db_path).unwrap();
        let peer_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let now = 1_700_000_000_000u64;

        // Blocker 1a: Cannot bind transport_class = "lora" to sdr:// RX-only endpoint.
        let sdr_uri = format!("sdr://rtlsdr/rx-only/921400/{peer_hex}");
        repo.upsert_connection(
            "sdr-mismatch",
            "sdr",
            &sdr_uri,
            "soapy-ipc",
            None,
            true,
            None,
            now,
        )
        .unwrap();
        assert!(matches!(
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "sdr-mismatch".to_string(),
                transport_class: "lora".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "VN_MIC_AS923_2".to_string(),
                mtu_bytes: 255,
                max_tx_power_dbm: 14,
                duty_cycle_ppm: 10_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 921_400,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            }),
            Err(ConnectionRepositoryError::InvalidInput(_))
        ));

        // Blocker 1b: Cannot dodge SMS/SBD tariff_cap_minor_units using transport_class = "nbiot".
        let sms_uri = format!("sms://+84901234567/{peer_hex}");
        repo.upsert_connection(
            "sms-mismatch",
            "sms",
            &sms_uri,
            "at-pdu",
            None,
            true,
            None,
            now,
        )
        .unwrap();
        assert!(matches!(
            repo.upsert_transport_link_policy(TransportLinkPolicyInput {
                connection_id: "sms-mismatch".to_string(),
                transport_class: "nbiot".to_string(),
                peer_static_pubkey_hex: peer_hex.to_string(),
                pairing_mode: PairingMode::PinnedIk,
                pairing_expires_at_ms: None,
                regulatory_domain: "CELLULAR_CERTIFIED".to_string(),
                mtu_bytes: 140,
                max_tx_power_dbm: 23,
                duty_cycle_ppm: 1_000_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
                band_freq_khz: 0,
                tier2_declaration_id: None,
                allow_unencrypted_amateur: false,
                coax_interlock_confirmed: false,
                expected_connection_revision: 1,
                updated_at_ms: now,
            }),
            Err(ConnectionRepositoryError::InvalidInput(_))
        ));

        // Blocker 1c: Defense-in-depth if transport_link_policies row is tampered directly in SQLite.
        repo.upsert_transport_link_policy(TransportLinkPolicyInput {
            connection_id: "sdr-mismatch".to_string(),
            transport_class: "sdr".to_string(),
            peer_static_pubkey_hex: peer_hex.to_string(),
            pairing_mode: PairingMode::PinnedIk,
            pairing_expires_at_ms: None,
            regulatory_domain: "VN_MIC_AS923_2".to_string(),
            mtu_bytes: 255,
            max_tx_power_dbm: 10,
            duty_cycle_ppm: 10_000,
            dwell_time_ms_cap: 0,
            tariff_cap_minor_units: None,
            allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
            band_freq_khz: 921_400,
            tier2_declaration_id: None,
            allow_unencrypted_amateur: false,
            coax_interlock_confirmed: false,
            expected_connection_revision: 1,
            updated_at_ms: now,
        })
        .unwrap();
        repo.grant_egress(
            "ws",
            "op",
            "g-sdr-tamper",
            "sdr-mismatch",
            "HANDLE_DELTA",
            "tx",
            None,
            None,
            now + 1,
        )
        .unwrap();
        repo.connection
            .execute(
                "UPDATE transport_link_policies SET transport_class = 'lora' WHERE connection_id = 'sdr-mismatch'",
                [],
            )
            .unwrap();
        assert!(matches!(
            repo.admit_transport_tx(&TransportTxRequest {
                workspace_id: "ws".to_string(),
                owner_id: "op".to_string(),
                connection_id: "sdr-mismatch".to_string(),
                destination_endpoint: sdr_uri,
                peer_static_pubkey_hex: peer_hex.to_string(),
                expected_connection_revision: 1,
                data_class: "HANDLE_DELTA".to_string(),
                operation: "tx".to_string(),
                airtime_ms: 16,
                freq_khz: 921_400,
                sf: 7,
                bw_khz: 125,
                tx_power_dbm: 0,
                encrypted: true,
                cost_minor_units: 0,
                message_units: 1,
                now_ms: now + 10,
            }),
            Err(ConnectionRepositoryError::PermissionDenied)
        ));

        // Blocker 2: EU_ETSI_868 Band Q policy (869.5 MHz, 27 dBm) must reject Band K/L/M freq overrides and Band K/L/M > 14 dBm!
        let etsi_q_uri = format!("lora://eu-868-q/869500/{peer_hex}");
        repo.upsert_connection(
            "etsi-q",
            "lora-rnode",
            &etsi_q_uri,
            "aegis-aip2-bin",
            None,
            true,
            None,
            now,
        )
        .unwrap();
        repo.upsert_transport_link_policy(TransportLinkPolicyInput {
            connection_id: "etsi-q".to_string(),
            transport_class: "lora".to_string(),
            peer_static_pubkey_hex: peer_hex.to_string(),
            pairing_mode: PairingMode::PinnedIk,
            pairing_expires_at_ms: None,
            regulatory_domain: "EU_ETSI_868".to_string(),
            mtu_bytes: 115,
            max_tx_power_dbm: 27,
            duty_cycle_ppm: 100_000,
            dwell_time_ms_cap: 0,
            tariff_cap_minor_units: None,
            allowed_wire_classes: vec!["HANDLE_DELTA".to_string()],
            band_freq_khz: 869_500,
            tier2_declaration_id: None,
            allow_unencrypted_amateur: false,
            coax_interlock_confirmed: false,
            expected_connection_revision: 1,
            updated_at_ms: now,
        })
        .unwrap();
        repo.grant_egress(
            "ws",
            "op",
            "g-etsi-q",
            "etsi-q",
            "HANDLE_DELTA",
            "tx",
            None,
            None,
            now + 1,
        )
        .unwrap();

        // Legitimate Band Q 869.5 MHz @ 27 dBm succeeds
        repo.admit_transport_tx(&TransportTxRequest {
            workspace_id: "ws".to_string(),
            owner_id: "op".to_string(),
            connection_id: "etsi-q".to_string(),
            destination_endpoint: etsi_q_uri.clone(),
            peer_static_pubkey_hex: peer_hex.to_string(),
            expected_connection_revision: 1,
            data_class: "HANDLE_DELTA".to_string(),
            operation: "tx".to_string(),
            airtime_ms: 100,
            freq_khz: 869_500,
            sf: 7,
            bw_khz: 125,
            tx_power_dbm: 27,
            encrypted: true,
            cost_minor_units: 0,
            message_units: 1,
            now_ms: now + 20,
        })
        .unwrap();

        // Cross-subband overrides (Band K 863.5 MHz / Band L 868.1 MHz @ 27 dBm) fail closed!
        for illegal_freq in [863_500u32, 868_100u32] {
            assert!(matches!(
                repo.admit_transport_tx(&TransportTxRequest {
                    workspace_id: "ws".to_string(),
                    owner_id: "op".to_string(),
                    connection_id: "etsi-q".to_string(),
                    destination_endpoint: etsi_q_uri.clone(),
                    peer_static_pubkey_hex: peer_hex.to_string(),
                    expected_connection_revision: 1,
                    data_class: "HANDLE_DELTA".to_string(),
                    operation: "tx".to_string(),
                    airtime_ms: 100,
                    freq_khz: illegal_freq,
                    sf: 7,
                    bw_khz: 125,
                    tx_power_dbm: 27,
                    encrypted: true,
                    cost_minor_units: 0,
                    message_units: 1,
                    now_ms: now + 30,
                }),
                Err(ConnectionRepositoryError::RegulatoryBlocked(_))
            ));
        }

        // Even standalone resolve_regulatory_airtime_window enforces Band K/L/M <= 14 dBm independently
        let mut synthetic_q = repo.get_transport_link_policy("etsi-q").unwrap().unwrap();
        synthetic_q.band_freq_khz = 0;
        assert!(matches!(
            resolve_regulatory_airtime_window(&synthetic_q, 863_500, 7, 125, 15, 50),
            Err(ConnectionRepositoryError::RegulatoryBlocked(_))
        ));
        assert!(matches!(
            resolve_regulatory_airtime_window(&synthetic_q, 868_100, 7, 125, 27, 50),
            Err(ConnectionRepositoryError::RegulatoryBlocked(_))
        ));
    }

    #[test]
    fn pool_selection_cas_token_generation_backoff_and_session_affinity_fail_closed() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("pool.db");
        let mut repo = ConnectionRepository::open(&db_path).unwrap();
        let t0 = 1_750_000_000_000u64;

        repo.upsert_connection(
            "acct-primary",
            "openai",
            "https://api.openai.com/v1",
            "openai-responses",
            Some("os-keyring:openai:primary"),
            true,
            None,
            t0,
        )
        .unwrap();
        repo.upsert_connection(
            "acct-backup",
            "openai",
            "https://api.openai.com/v1",
            "openai-responses",
            Some("os-keyring:openai:backup"),
            true,
            None,
            t0,
        )
        .unwrap();

        let primary_meta = repo
            .update_connection_pool_meta(
                "acct-primary",
                "oauth2_pkce_loopback",
                "openai-prod",
                10,
                "active",
                Some("socks5h://127.0.0.1:1080"),
                t0 + 1,
            )
            .unwrap();
        assert_eq!(primary_meta.priority, 10);
        assert_eq!(primary_meta.token_generation, 0);

        repo.update_connection_pool_meta(
            "acct-backup",
            "oauth2_device_code",
            "openai-prod",
            20,
            "active",
            None,
            t0 + 2,
        )
        .unwrap();

        // Proxy URL with credentials must fail closed
        assert!(validate_egress_proxy_url("http://user:pass@127.0.0.1:8080").is_err());
        assert!(validate_egress_proxy_url("ftp://127.0.0.1:21").is_err());

        // Monotonic CAS token_generation fence
        let g1 = repo
            .advance_token_generation("acct-primary", 0, Some(t0 + 3_600_000), t0 + 10)
            .unwrap();
        assert_eq!(g1, 1);
        assert!(matches!(
            repo.advance_token_generation("acct-primary", 0, Some(t0 + 7_200_000), t0 + 11),
            Err(ConnectionRepositoryError::Conflict(_))
        ));

        // Highest priority (lowest int) wins
        let chosen = repo
            .select_pool_connection("openai-prod", t0 + 20)
            .unwrap()
            .unwrap();
        assert_eq!(chosen.connection_id, "acct-primary");

        // Pin two sessions: one without checkpoint, one with portable checkpoint
        repo.bind_session_affinity("sess-no-cp", "openai-prod", "acct-primary", None, t0 + 30)
            .unwrap();
        repo.bind_session_affinity(
            "sess-with-cp",
            "openai-prod",
            "acct-primary",
            Some(b"portable-state-v1"),
            t0 + 31,
        )
        .unwrap();

        // Oversized checkpoint (> 8 MiB) rejected fail-closed
        let oversized = vec![0u8; MAX_CHECKPOINT_BYTES + 1];
        assert!(
            repo.bind_session_affinity(
                "sess-huge",
                "openai-prod",
                "acct-primary",
                Some(&oversized),
                t0 + 32
            )
            .is_err()
        );

        // Trigger persistent 60m rotated-token backoff on acct-primary
        let until = repo
            .record_refresh_backoff("acct-primary", "rotated_token", t0 + 40, None)
            .unwrap();
        assert_eq!(until, t0 + 40 + BACKOFF_ROTATED_TOKEN_MS);

        // Reopen DB to prove backoff persists across process restart
        drop(repo);
        let reopened = ConnectionRepository::open(&db_path).unwrap();
        let next_chosen = reopened
            .select_pool_connection("openai-prod", t0 + 50)
            .unwrap()
            .unwrap();
        assert_eq!(next_chosen.connection_id, "acct-backup");

        // Session without portable checkpoint MUST fail closed (409), never silently mix accounts
        assert_eq!(
            reopened
                .resolve_session_affinity("sess-no-cp", t0 + 50)
                .unwrap(),
            SessionAffinityResolution::AccountBindingUnavailable {
                status_code: 409,
                reason: "pinned upstream account unavailable without portable continuation checkpoint",
            }
        );

        // Session WITH portable checkpoint fails over cleanly to acct-backup
        assert_eq!(
            reopened
                .resolve_session_affinity("sess-with-cp", t0 + 50)
                .unwrap(),
            SessionAffinityResolution::PortableFailover {
                previous_connection_id: "acct-primary".to_string(),
                connection_id: "acct-backup".to_string(),
                token_generation: 0,
                checkpoint_bytes: b"portable-state-v1".len(),
            }
        );

        // Portable checkpoint payload is retrievable verbatim
        assert_eq!(
            reopened.get_session_checkpoint("sess-with-cp").unwrap(),
            Some(b"portable-state-v1".to_vec())
        );

        // Hardened egress proxy URL validation rejects malformed ports, empty hosts, paths, and control chars
        assert!(validate_egress_proxy_url("http://:8080").is_err());
        assert!(validate_egress_proxy_url("http://127.0.0.1:0").is_err());
        assert!(validate_egress_proxy_url("http://127.0.0.1:99999").is_err());
        assert!(validate_egress_proxy_url("http://127.0.0.1:8080/leak").is_err());
        assert!(validate_egress_proxy_url("http://127.0.0.1\n:8080").is_err());
        assert!(validate_egress_proxy_url("socks5h://[::1]:1080").is_ok());

        // `cooldown` (even with NULL cooldown_until_ms), `paused`, and `reauth_required` MUST NOT be selected
        let mut reopened_mut = ConnectionRepository::open(&db_path).unwrap();
        reopened_mut
            .update_connection_pool_meta(
                "acct-backup",
                "oauth2_device_code",
                "openai-prod",
                20,
                "cooldown",
                None,
                t0 + 60,
            )
            .unwrap();
        assert!(
            reopened_mut
                .select_pool_connection("openai-prod", t0 + 70)
                .unwrap()
                .is_none()
        );
        reopened_mut
            .update_connection_pool_meta(
                "acct-backup",
                "oauth2_device_code",
                "openai-prod",
                20,
                "reauth_required",
                None,
                t0 + 80,
            )
            .unwrap();
        assert!(
            reopened_mut
                .select_pool_connection("openai-prod", t0 + 90)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn endpoint_validation_rejects_bracketed_loopback_with_trailing_host_or_bad_port() {
        assert!(validate_endpoint("http://[::1].attacker.example:8080/v1").is_err());
        assert!(validate_endpoint("http://[localhost].attacker.example/v1").is_err());
        assert!(validate_endpoint("http://[::1]:notaport/v1").is_err());
        assert!(validate_endpoint("https://example.com\\@evil.com/v1").is_err());
        assert!(validate_endpoint("http://[::1]:8080/v1").is_ok());
    }

    #[test]
    fn acp_utcp_protocol_discriminator_and_mode_a_blocks_failover() {
        assert_eq!(
            classify_connection_protocol("acp-v2").unwrap(),
            ConnectionProtocolDiscriminator::Acp
        );
        assert_eq!(
            classify_connection_protocol("utcp-v1").unwrap(),
            ConnectionProtocolDiscriminator::Utcp
        );
        assert!(classify_connection_protocol("unknown-proto").is_err());

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("mode_a.db");
        let mut repo = ConnectionRepository::open(&db_path).unwrap();
        let t0 = 1_750_000_000_000u64;

        repo.upsert_connection(
            "acp-primary",
            "antigravity",
            "http://127.0.0.1:9001",
            "acp",
            None,
            true,
            None,
            t0,
        )
        .unwrap();
        repo.upsert_connection(
            "acp-backup",
            "antigravity",
            "http://127.0.0.1:9002",
            "acp",
            None,
            true,
            None,
            t0,
        )
        .unwrap();
        repo.update_connection_pool_meta(
            "acp-primary",
            "cli_delegated",
            "acp-pool",
            10,
            "cooldown",
            None,
            t0 + 1,
        )
        .unwrap();
        repo.update_connection_pool_meta(
            "acp-backup",
            "cli_delegated",
            "acp-pool",
            20,
            "active",
            None,
            t0 + 2,
        )
        .unwrap();
        repo.bind_session_affinity(
            "sess-acp",
            "acp-pool",
            "acp-primary",
            Some(b"checkpoint"),
            t0 + 3,
        )
        .unwrap();

        let res = repo.resolve_session_affinity("sess-acp", t0 + 4).unwrap();
        assert!(matches!(
            res,
            SessionAffinityResolution::AccountBindingUnavailable {
                status_code: 409,
                ..
            }
        ));
    }
}
