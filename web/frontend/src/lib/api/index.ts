import { chatAndPrivacyApi } from './chatAndPrivacy'
import { discoveryApi } from './discovery'
import { securityApi } from './security'
import { systemApi } from './system'

export { ApiError } from './client'

export type {
  ApiKeyInfo,
  BackupInspectResponse,
  BackupRestoreResponse,
  BootstrapStatus,
  EncryptedBackupManifest,
  ServiceStatusItem,
  TlsCertificateInfo,
  User,
  WatchdogCheckStatus,
  WatchdogIncident,
  WatchdogStatusResponse,
} from './system'

export type {
  LocalLlmEndpoint,
  PfSenseDiscoveredInterface,
  PfSenseDiscoveryResult,
} from './discovery'

export type {
  DashboardOverview,
  DiscoveredDevice,
  EndpointAgent,
  EnrollmentInfo,
  ExplorerEvent,
  GlobalWhitelists,
  KnownEndpointRule,
  KnownFlowRule,
  KnownFritzBoxRule,
  ManualTrigger,
  RuleSuggestionsBundle,
  RulesBundle,
  SecurityReport,
  SuggestedRule,
} from './security'

export type {
  ChatConfig,
  ChatMessage,
  ChatObjectRef,
  ChatSessionDetail,
  ChatSessionSummary,
  ChatStreamEvent,
  ChatToolCallTrace,
  ChatToolInfo,
  PrivacyAuditDetail,
  PrivacyAuditItem,
  PrivacyAuditListResponse,
  PrivacyAuditSummary,
} from './chatAndPrivacy'

export const api = {
  ...systemApi,
  ...discoveryApi,
  ...securityApi,
  ...chatAndPrivacyApi,
}
