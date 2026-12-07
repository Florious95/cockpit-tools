//! Versioned account automation commands used by the desktop host and CLI.

use serde::{Deserialize, Serialize};
use serde_json::Value;

macro_rules! platforms {
    ($($(#[$attribute:meta])* $variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub enum AccountPlatform {
            $($(#[$attribute])* #[serde(rename = $name)] $variant),+
        }

        impl AccountPlatform {
            pub const ALL: &'static [Self] = &[$($(#[$attribute])* Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($(#[$attribute])* Self::$variant => $name),+ }
            }
        }
    };
}

platforms! {
    Antigravity => "antigravity",
    AntigravityIde => "antigravity_ide",
    #[cfg(target_os = "macos")]
    GeminiDesktop => "gemini_desktop",
    T3Code => "t3code",
    Codex => "codex",
    Claude => "claude_manager",
    Zed => "zed",
    Copilot => "github-copilot",
    Windsurf => "windsurf",
    Kiro => "kiro",
    Cursor => "cursor",
    Grok => "grok",
    Codebuddy => "codebuddy",
    CodebuddyCn => "codebuddy_cn",
    Qoder => "qoder",
    QoderCn => "qoder_cn",
    Zcode => "zcode",
    Trae => "trae",
    TraeSolo => "trae_solo",
    TraeCn => "trae_cn",
    TraeSoloCn => "trae_solo_cn",
    Workbuddy => "workbuddy",
    WorkbuddyAi => "workbuddy_ai",
    Minimax => "minimaxcode",
}

pub const VERSION: u32 = 1;
pub const REQUEST_TYPE: &str = "request.automation";
pub const RESPONSE_TYPE: &str = "response.automation";
pub const CODEBUDDY_CN_CLI_TARGET: &str = "codebuddy_cn_cli";
pub const CLIENT_ACTIONS_FEATURE: &str = "client_actions_v1";
pub const AGY_LAUNCH_POOL_FEATURE: &str = "agy_launch_pool_v1";
pub const AGY_POOL_WEB_FEATURE: &str = "agy_launch_pool_web_v1";
pub const AGY_DETECTED_FEATURE: &str = "agy_detected_adoption_v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyPresenceLock {
    pub conversation_id: String,
    pub device: String,
    pub inode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyDetectedFingerprint {
    pub old_pid: u32,
    pub old_start_time: u64,
    pub uid: u32,
    pub exe: String,
    pub cwd: String,
    pub socket: String,
    pub socket_dev: String,
    pub socket_ino: String,
    pub pane_id: String,
    pub pane_pid: u32,
    pub pane_start_time: u64,
    pub tty: String,
    pub fg_pgid: u32,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyDetectedPhase { BeforeStop, ShellReady }

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AgyLaunchMetadata {
    pub cwd: Option<String>,
    pub initial_bypass: Option<bool>,
    pub initial_conversation_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgyReplaceToken(pub String);

impl std::fmt::Debug for AgyReplaceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl AccountPlatform {
    fn requires_client_actions(self) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::GeminiDesktop => true,
            Self::T3Code => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "operation",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Operation {
    Health,
    AgyAcquire {
        launcher_pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<AgyLaunchMetadata>,
    },
    AgyActivate { lease_id: String, child_pid: u32 },
    AgyConfirm { lease_id: String },
    AgyRelease { lease_id: String },
    AgyStatus,
    AgyPoolView,
    AgyConversationTitles {
        conversation_ids: Vec<String>,
    },
    AgyReplacePrepare {
        old_launch_id: String,
        #[serde(default)]
        target_account_id: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_manual_override: bool,
        #[serde(default)]
        exclude_account_ids: Vec<String>,
    },
    AgyReplaceAbort { replace_token: AgyReplaceToken },
    AgyReplaceClaim {
        launcher_pid: u32,
        replace_token: AgyReplaceToken,
        #[serde(default)]
        metadata: Option<AgyLaunchMetadata>,
    },
    AgyDetectedProcesses,
    AgyDetectedPrepare {
        fingerprint: AgyDetectedFingerprint,
        #[serde(default)] target_account_id: Option<String>,
        #[serde(default)] exclude_account_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_manual_override: bool,
        #[serde(default)] resume_conversation_id: Option<String>,
        #[serde(default)] presence_lock: Option<AgyPresenceLock>,
    },
    AgyDetectedValidate { replace_token: AgyReplaceToken, phase: AgyDetectedPhase },
    AgyDetectedStop { replace_token: AgyReplaceToken },
    AgyDetectedAbort { replace_token: AgyReplaceToken },
    AgyDetectedClaim {
        launcher_pid: u32,
        replace_token: AgyReplaceToken,
        #[serde(default)] metadata: Option<AgyLaunchMetadata>,
    },
    Platforms,
    List {
        platform: AccountPlatform,
    },
    ListCodebuddyCnCli,
    Quota {
        platform: AccountPlatform,
        account_id: String,
        #[serde(default)]
        refresh: bool,
    },
    CodebuddyCnCliQuota {
        account_id: String,
        #[serde(default)]
        refresh: bool,
    },
    Switch {
        platform: AccountPlatform,
        account_id: String,
    },
    SwitchAndStart {
        platform: AccountPlatform,
        account_id: String,
    },
    CodexDefaultStatus,
    T3CodeInstances,
    T3CodeProviders {
        t3_instance_id: Option<String>,
        driver: Option<String>,
    },
    T3CodeSwitchProvider {
        t3_instance_id: Option<String>,
        driver: String,
        provider_instance_id: Option<String>,
        account_id: String,
    },
    LaunchCodebuddyCnCli {
        account_id: String,
    },
    ApiMembers,
    ApiAdd {
        account_ids: Vec<String>,
    },
    ApiRemove {
        account_ids: Vec<String>,
    },
}

impl Operation {
    pub fn required_feature(&self) -> Option<&'static str> {
        let required = match self {
            Self::AgyAcquire { .. } | Self::AgyActivate { .. } | Self::AgyConfirm { .. }
            | Self::AgyRelease { .. } | Self::AgyStatus => return Some(AGY_LAUNCH_POOL_FEATURE),
            Self::AgyPoolView | Self::AgyConversationTitles { .. } | Self::AgyReplacePrepare { .. } | Self::AgyReplaceAbort { .. }
            | Self::AgyReplaceClaim { .. } => return Some(AGY_POOL_WEB_FEATURE),
            Self::AgyDetectedProcesses | Self::AgyDetectedPrepare { .. } | Self::AgyDetectedValidate { .. }
            | Self::AgyDetectedStop { .. } | Self::AgyDetectedAbort { .. } | Self::AgyDetectedClaim { .. } =>
                return Some(AGY_DETECTED_FEATURE),
            Self::Health
            | Self::SwitchAndStart { .. }
            | Self::CodexDefaultStatus
            | Self::T3CodeInstances
            | Self::T3CodeProviders { .. }
            | Self::T3CodeSwitchProvider { .. } => true,
            Self::List { platform }
            | Self::Quota { platform, .. }
            | Self::Switch { platform, .. } => platform.requires_client_actions(),
            _ => false,
        };
        required.then_some(CLIENT_ACTIONS_FEATURE)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub version: u32,
    pub request_id: String,
    pub auth_token: String,
    pub command: Operation,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Request")
            .field("version", &self.version)
            .field("request_id", &self.request_id)
            .field("command", &self.command)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub version: u32,
    pub request_id: String,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Ok { data: Value },
    Error { code: String, message: String },
}
