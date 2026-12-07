import { unknownEndpointMessage } from "../lib/versionCheck";
import type {
  AuditEntry,
  LogFile,
  MacHistory,
  MacTrace,
  DiscoveryResult,
  Topology,
  Me,
  Role,
  User,
  UserWithPassword,
  Group,
  GroupInput,
  LlmModel,
  LlmSettings,
  LlmSettingsInput,
  LogFileDetail,
  Mute,
  MuteInput,
  NetAnalysisPrefs,
  NetPrefsInput,
  NetProbe,
  NetStartItem,
  NetStartResult,
  NetCaptureState,
  VersionInfo,
  PlaybookSource,
  PackagesData,
  ResultPoint,
  ConfigFile,
  ImportReport,
  ProbeResult,
  Server,
  ServerInput,
  ServerStatus,
  ServerStatusDetail,
  Settings,
  SshKey,
  SshKeyGenerate,
  SshKeyImport,
  Task,
  TaskInput,
  TaskKind,
  TaskKindInfo,
  TaskRun,
  TaskRunDetail, NotificationChannel, NotificationChannelInput, NotificationLogEntry, ConsoleInfo, SnmpDefaults } from "./types";

export class ApiError extends Error {
  status: number;
  /** machine readable reason from the backend, e.g. "login_required", "forbidden" */
  code: string | null;
  constructor(status: number, message: string, code: string | null = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "ApiError";
  }
}

/** Fired on window when a request answers 401 (session ended): the auth provider shows the login. */
export const UNAUTHORIZED_EVENT = "symoi:unauthorized";

/** Build a query string, skipping null/undefined/"" values. */
export function buildQuery(params: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === "") continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      // X-Symoi: changing requests must come from the UI (CSRF protection in the backend)
      headers: body !== undefined ? { "Content-Type": "application/json", "X-Symoi": "1" } : { "X-Symoi": "1" },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new ApiError(0, `Network error: ${(e as Error).message}`);
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let json: unknown = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (!res.ok) {
    const msg =
      json && typeof json === "object" && "error" in json && typeof (json as { error: unknown }).error === "string"
        ? (json as { error: string }).error
        : `${res.status} ${res.statusText || "Request failed"}`;
    const code =
      json && typeof json === "object" && "code" in json && typeof (json as { code: unknown }).code === "string" ? (json as { code: string }).code : null;
    // the backend's answer for unknown paths: usually a backend older than the UI
    if (res.status === 404 && msg === "no such API endpoint") throw new ApiError(404, unknownEndpointMessage(path.split("?")[0]));
    // a failed login is a 401 as well, but no ended session
    if (res.status === 401 && path !== "/auth/login" && typeof window !== "undefined") window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    throw new ApiError(res.status, msg, code);
  }
  return json as T;
}

const get = <T>(p: string) => request<T>("GET", p);
const post = <T>(p: string, b?: unknown) => request<T>("POST", p, b ?? {});
const put = <T>(p: string, b: unknown) => request<T>("PUT", p, b);
const del = (p: string) => request<void>("DELETE", p);

export const api = {
  // Login, users, audit log
  me: () => get<Me>("/auth/me"),
  login: (username: string, password: string) => post<Me>("/auth/login", { username, password }),
  logout: () => post<void>("/auth/logout"),
  changePassword: (currentPassword: string, newPassword: string) =>
    post<Me>("/auth/password", { current_password: currentPassword, new_password: newPassword }),
  listUsers: () => get<User[]>("/users"),
  createUser: (username: string, role: Role) => post<UserWithPassword>("/users", { username, role }),
  updateUser: (id: number, b: { role?: Role; disabled?: boolean }) => put<User>(`/users/${id}`, b),
  resetUserPassword: (id: number) => post<UserWithPassword>(`/users/${id}/reset-password`),
  deleteUser: (id: number) => del(`/users/${id}`),
  audit: (limit = 200) => get<AuditEntry[]>(`/audit${buildQuery({ limit })}`),
  // Notifications
  notificationChannels: () => get<NotificationChannel[]>("/notifications/channels"),
  createNotificationChannel: (b: NotificationChannelInput) => post<NotificationChannel>("/notifications/channels", b),
  updateNotificationChannel: (id: number, b: NotificationChannelInput) => put<NotificationChannel>(`/notifications/channels/${id}`, b),
  deleteNotificationChannel: (id: number) => del(`/notifications/channels/${id}`),
  testNotificationChannel: (id: number) => post<{ ok: boolean; error: string | null }>(`/notifications/channels/${id}/test`),
  notificationLog: (limit = 50, channelId?: number) => get<NotificationLogEntry[]>(`/notifications/log${buildQuery({ limit, channel_id: channelId })}`),

  // SSH keys
  listSshKeys: () => get<SshKey[]>("/ssh-keys"),
  importSshKey: (b: SshKeyImport) => post<SshKey>("/ssh-keys", b),
  generateSshKey: (b: SshKeyGenerate) => post<SshKey>("/ssh-keys/generate", b),
  deleteSshKey: (id: number) => del(`/ssh-keys/${id}`),

  // Servers
  listServers: () => get<Server[]>("/servers"),
  getServer: (id: number) => get<Server>(`/servers/${id}`),
  createServer: (b: ServerInput) => post<Server>("/servers", b),
  updateServer: (id: number, b: ServerInput) => put<Server>(`/servers/${id}`, b),
  deleteServer: (id: number) => del(`/servers/${id}`),
  testServer: (id: number) => post<{ success: boolean; message: string }>(`/servers/${id}/test`),
  probeServer: (b: ServerInput & { server_id?: number | null }) => post<ProbeResult>("/servers/probe", b),
  /** taskIds omitted: all enabled monitoring tasks (no actions such as server updates). */
  // overrides: parameter values for this run only (e.g. { check_only: false } of the release upgrade)
  runServer: (id: number, taskIds?: number[], overrides?: Record<string, unknown>) =>
    post<{ queued: number }>(`/servers/${id}/run`, { ...(taskIds ? { task_ids: taskIds } : {}), ...(overrides ? { overrides } : {}) }),

  // Task kinds / tasks
  listTaskKinds: () => get<TaskKindInfo[]>("/task-kinds"),
  getPlaybook: (kind: TaskKind) => get<PlaybookSource>(`/task-kinds/${kind}/playbook`),
  checkPlaybook: (content: string) => post<{ ok: boolean; message: string }>("/playbooks/check", { content }),
  listTasks: () => get<Task[]>("/tasks"),
  getTask: (id: number) => get<Task>(`/tasks/${id}`),
  createTask: (b: TaskInput) => post<Task>("/tasks", b),
  updateTask: (id: number, b: TaskInput) => put<Task>(`/tasks/${id}`, b),
  setServerTask: (serverId: number, taskId: number, runs: boolean) => put<Task>(`/servers/${serverId}/tasks/${taskId}`, { runs }),
  deleteTask: (id: number) => del(`/tasks/${id}`),
  runTask: (id: number, serverId: number | null = null, overrides?: Record<string, unknown>) =>
    post<{ queued: number }>(`/tasks/${id}/run`, { server_id: serverId, ...(overrides ? { overrides } : {}) }),

  // Runs
  listRuns: (q: { server_id?: number; task_id?: number; limit?: number } = {}) =>
    get<TaskRun[]>(`/runs${buildQuery(q)}`),
  getRun: (id: number) => get<TaskRunDetail>(`/runs/${id}`),

  // Collected data
  results: <T = unknown>(serverId: number, kind: TaskKind, q: { limit?: number; since?: string } = {}) =>
    get<ResultPoint<T>[]>(`/servers/${serverId}/results${buildQuery({ kind, ...q })}`),
  packages: (serverId: number) => get<ResultPoint<PackagesData> | null>(`/servers/${serverId}/packages`),

  // Logs
  listLogs: (serverId: number, latest = true) => get<LogFile[]>(`/servers/${serverId}/logs${buildQuery({ latest })}`),
  getLog: (id: number) => get<LogFileDetail>(`/logs/${id}`),

  // Status
  status: () => get<ServerStatus[]>("/status"),
  serverStatus: (id: number) => get<ServerStatusDetail>(`/servers/${id}/status`),

  // Settings
  getSettings: () => get<Settings>("/settings"),
  version: () => get<VersionInfo>("/version"),
  exportConfig: (secrets: boolean) => get<ConfigFile>(`/config/export?secrets=${secrets}`),
  importConfig: (config: ConfigFile, mode: "merge" | "replace", dryRun: boolean) =>
    post<ImportReport>("/config/import", { config, mode, dry_run: dryRun }),
  getLlmSettings: () => get<LlmSettings>("/settings/llm"),
  putLlmSettings: (b: LlmSettingsInput) => put<LlmSettings>("/settings/llm", b),
  listLlmModels: (b?: LlmSettingsInput) => post<{ models: LlmModel[] }>("/settings/llm/models", b ?? {}),
  testLlm: (b?: LlmSettingsInput) => post<{ success: boolean; message: string; latency_ms?: number }>("/settings/llm/test", b ?? {}),
  listGroups: () => get<Group[]>("/groups"),
  createGroup: (b: GroupInput) => post<Group>("/groups", b),
  updateGroup: (id: number, b: GroupInput) => put<Group>(`/groups/${id}`, b),
  deleteGroup: (id: number) => del(`/groups/${id}`),
  /** taskIds omitted: all enabled monitoring tasks on every enabled member. */
  runGroup: (id: number, taskIds?: number[], overrides?: Record<string, unknown>) =>
    post<{ queued: number; servers: number }>(`/groups/${id}/run`, { ...(taskIds ? { task_ids: taskIds } : {}), ...(overrides ? { overrides } : {}) }),
  listMutes: (serverId?: number) => get<Mute[]>(`/mutes${buildQuery({ server_id: serverId })}`),
  createMute: (b: MuteInput) => post<Mute>("/mutes", b),
  deleteMute: (id: number) => del(`/mutes/${id}`),
  putSettings: (b: Settings) => put<Settings>("/settings", b),

  // Network analysis (live capture)
  macTrace: (q: string) => get<MacTrace>(`/mac-trace${buildQuery({ q })}`),
  // Topology
  topology: () => get<Topology>("/topology"),
  discover: (b: { seeds: number[]; max_depth?: number; allowed_networks?: string[]; timeout_secs?: number }) =>
    post<DiscoveryResult>("/topology/discover", b),
  latestDiscovery: () => get<DiscoveryResult | null>("/topology/discovery"),
  macHistory: (serverId: number) => get<MacHistory>(`/servers/${serverId}/mac-history`),
  getSnmpDefaults: () => get<SnmpDefaults>("/settings/snmp"),
  putSnmpDefaults: (community: string) => put<SnmpDefaults>("/settings/snmp", { community }),
  consoleInfo: (serverId: number) => get<ConsoleInfo>(`/console/${serverId}`),
  netPrefs: () => get<NetAnalysisPrefs[]>("/net-analysis/prefs"),
  putNetPrefs: (serverId: number, b: NetPrefsInput) => put<NetAnalysisPrefs>(`/net-analysis/prefs/${serverId}`, b),
  netProbe: (serverId: number) => post<NetProbe>(`/net-analysis/probe/${serverId}`, {}),
  netStart: (servers: NetStartItem[]) => post<NetStartResult>("/net-analysis/start", { servers }),
  netStop: (serverIds: number[] = []) => post<{ stopped: number[] }>("/net-analysis/stop", { server_ids: serverIds }),
  netState: () => get<NetCaptureState[]>("/net-analysis/state"),
};

export function errorMessage(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}
