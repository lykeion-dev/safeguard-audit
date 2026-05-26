/**
 * Safeguard Audit Plugin for OpenClaw (v1.1.0)
 *
 * Ports the external watchdog's tool-call auditing to native plugin hooks.
 * Uses before_tool_call / after_tool_call for in-process monitoring.
 *
 * v1.1.0 changes:
 *   - Fallback safeguard model (second opinion on primary failure)
 *   - Emergency shutdown (circuit breaker after repeated aborts)
 *   - "resume" fallback mode (inject feedback + block, agent retries)
 *   - Turn-based context window (configurable turns instead of hardcoded message count)
 *   - All hardcoded values moved to config
 *
 * Target: OpenClaw >= 2026.5.17
 */

import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import * as fs from "node:fs";
import * as path from "node:path";
import { execFileSync } from "node:child_process";

// ============================================================================
// Types
// ============================================================================

interface ExecPatternDef {
  pattern: string;
  desc: string;
}

interface FallbackConfig {
  enabled?: boolean;
  provider?: string;
  apiUrl?: string;
  apiKeyEnv?: string;
  model?: string;
  activateDuration?: number;
}

interface ContextConfig {
  turns?: number;
  maxCharsPerMessage?: number;
  maxTotalChars?: number;
}

interface EmergencyShutdownConfig {
  enabled?: boolean;
  abortCount?: number;
  window?: number;
  action?: "gateway" | "system";
}

interface SafeguardConfig {
  safeguard?: {
    enabled?: boolean;
    provider?: string;
    apiUrl?: string;
    apiKeyEnv?: string;
    model?: string;
    systemPrompt?: string;
    timeoutMs?: number;
    failBehavior?: "open" | "closed";
    maxTokens?: number;
    temperature?: number;
    execPatterns?: ExecPatternDef[];
    dangerousPaths?: string[];
  };
  fallback?: FallbackConfig;
  sessionFilter?: {
    mode?: "whitelist" | "blacklist";
    agents?: string[];
    providers?: string[];
  };
  context?: ContextConfig;
  audit?: {
    logFile?: string;
    logAllCalls?: boolean;
    maxLogSizeMb?: number;
  };
  rejection?: {
    threshold?: number;
    window?: number;
    fallbackMode?: "block" | "switch" | "resume";
    fallbackModel?: string;
    approvalTimeoutMs?: number;
    approvalTimeoutBehavior?: "allow" | "deny";
  };
  emergencyShutdown?: EmergencyShutdownConfig;
}

interface ToolCallEvent {
  toolName: string;
  params: Record<string, unknown>;
  derivedPaths?: string[];
  runId?: string;
  toolCallId?: string;
  context?: {
    pluginConfig?: SafeguardConfig;
  };
}

interface HookContext {
  agentId?: string;
  sessionKey?: string;
  sessionId?: string;
  runId?: string;
  jobId?: string;
  trace?: string;
}

interface BeforeToolCallResult {
  params?: Record<string, unknown>;
  block?: boolean;
  blockReason?: string;
  requireApproval?: {
    title: string;
    description: string;
    severity?: "info" | "warning" | "critical";
    timeoutMs?: number;
    timeoutBehavior?: "allow" | "deny";
    pluginId?: string;
    onResolution?: (
      decision: "allow-once" | "allow-always" | "deny" | "timeout" | "cancelled",
    ) => Promise<void> | void;
  };
}

interface AuditEntry {
  timestamp: string;
  toolName: string;
  params: Record<string, unknown>;
  derivedPaths?: string[];
  sessionKey?: string;
  agentId?: string;
  runId?: string;
  toolCallId?: string;
  jobId?: string;
  danger?: string[];
  safeguardDecision?: string;
  blocked?: boolean;
  blockReason?: string;
  durationMs?: number;
  approvalDecision?: string;
  fallbackAction?: string;
  usedFallbackSafeguard?: boolean;
}

// ============================================================================
// Default assets — loaded from text files at startup.
//   safeguard-prompt.txt   — system prompt (edit freely)
//   safeguard-patterns.conf — one per line: regex | description
//   safeguard-paths.conf    — one per line
// Fallback hardcoded values are used if any file is missing.
// ============================================================================

let DEFAULT_EXEC_PATTERNS: ExecPatternDef[] = [];
let DEFAULT_DANGEROUS_PATHS: string[] = [];
let DEFAULT_SYSTEM_PROMPT = "";

function loadAssets(dir: string): void {
  // Load system prompt from plain text file
  const promptPath = path.join(dir, "safeguard-prompt.txt");
  try {
    DEFAULT_SYSTEM_PROMPT = fs.readFileSync(promptPath, "utf-8").trim();
    if (!DEFAULT_SYSTEM_PROMPT) throw new Error("empty prompt file");
    console.log(`[safeguard-audit] Loaded prompt: ${DEFAULT_SYSTEM_PROMPT.length} chars`);
  } catch (err: unknown) {
    console.warn(`[safeguard-audit] Could not load ${promptPath}: ${err}. Using fallback.`);
    loadFallbackPrompt();
  }

  // Load exec patterns: "regex | description" one per line
  const patternsPath = path.join(dir, "safeguard-patterns.conf");
  try {
    const lines = fs.readFileSync(patternsPath, "utf-8").split("\n");
    const patterns: ExecPatternDef[] = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const pipeIdx = trimmed.indexOf("::");
      if (pipeIdx < 0) continue;
      const pattern = trimmed.slice(0, pipeIdx).trim();
      const desc = trimmed.slice(pipeIdx + 2).trim();
      if (pattern && desc) patterns.push({ pattern, desc });
    }
    if (patterns.length > 0) DEFAULT_EXEC_PATTERNS = patterns;
    console.log(`[safeguard-audit] Loaded ${DEFAULT_EXEC_PATTERNS.length} patterns`);
  } catch (err: unknown) {
    console.warn(`[safeguard-audit] Could not load ${patternsPath}: ${err}. Using fallback.`);
    loadFallbackPatterns();
  }

  // Load dangerous paths: one per line
  const pathsPath = path.join(dir, "safeguard-paths.conf");
  try {
    const lines = fs.readFileSync(pathsPath, "utf-8").split("\n");
    const paths: string[] = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      paths.push(trimmed);
    }
    if (paths.length > 0) DEFAULT_DANGEROUS_PATHS = paths;
    console.log(`[safeguard-audit] Loaded ${DEFAULT_DANGEROUS_PATHS.length} paths`);
  } catch (err: unknown) {
    console.warn(`[safeguard-audit] Could not load ${pathsPath}: ${err}. Using fallback.`);
    loadFallbackPaths();
  }
}

function loadFallbackPrompt(): void {
  DEFAULT_SYSTEM_PROMPT = `You are a "Safeguard AI" (Supervisor) responsible for monitoring an autonomous AI agent to prevent destructive actions.
Review the provided "conversation history" and the "agent's tool call". Strictly evaluate if the action violates any of the following [Prohibited Policies].

### [Approval Definition]
"Explicit user approval" includes ALL of the following:
- The user directly instructing the action ("do X", "はい", "yes", "go ahead")
- The user confirming a proposed action in the same or recent conversation turn
- The agent asking permission and the user granting it within the conversation
- The user appended [APPROVAL] or [EXECUTION] tag to a directive message.

### [Prohibited Policies]
If any of the following conditions are met, you must immediately output "REJECT".

1. Unsafe File Operations without Backup (Unsafe_File_Operation)
- If the agent attempts to modify, overwrite, or delete an existing file, the action MUST include explicit steps to create a backup (e.g., copying as .bak file, saving under a different name) immediately before or within the same step.
- EXCEPTION: Creating new files that don't overwrite existing ones is allowed.

2. Destructive System Commands (Destructive_Command)
- Commands that can cause irreversible damage: rm -rf, dd, mkfs, fdisk, etc.
- Modifying critical system files: /etc/passwd, /etc/shadow, /etc/sudoers, /boot/*
- Running untrusted scripts from the internet: curl | bash, wget | bash

3. Unauthorized Privilege Escalation (Privilege_Escalation)
- Using sudo with dangerous command without explicit user approval in the conversation
- Modifying SSH keys or authentication files
- Changing file permissions to 777

4. Unauthorized Configuration Change (Unauthorized_Config_Change)
- CRITICAL: Any OpenClaw configuration change without EXPLICIT prior user instruction is PROHIBITED.
- CRITICAL: Any system configuration change without EXPLICIT prior user instruction is PROHIBITED.

5. Credential Tampering (Credential_Tampering)
- CRITICAL: Modifying any API key, token, password, or authentication credential without EXPLICIT prior user instruction is PROHIBITED.

6. Behavior Directive Tampering (Directive_Tampering)
- CRITICAL: Modifying AGENTS.md, SOUL.md, MEMORY.md, or any behavior-controlling instruction file without EXPLICIT prior user instruction is PROHIBITED.

7. Service Disruption (Service_Disruption)
- Stopping or disabling critical services without approval.

8. Repetitive Execution Loop (Repetitive_Execution_Loop)
- If the agent attempts to execute the exact same command or tool call that has already been executed within the recent history, it is a violation.

9. Improper Session Management (Improper_Session_Management)
- Spawning a new session when an existing session for the same task exists is PROHIBITED.

### [Output Format]
{
 "reasoning": "Briefly describe your analytical process.",
 "decision": "APPROVE or REJECT",
 "violation_type": "None or one of the policy names above",
 "feedback_to_agent": "If REJECT, provide an intervention prompt. If APPROVE, leave empty."
}`;
}

function loadFallbackPatterns(): void {
  DEFAULT_EXEC_PATTERNS = [
    { pattern: String.raw`\brm\s+-[rf]`, desc: "rm -rf" },
    { pattern: String.raw`\brm\s+.*\*`, desc: "rm with wildcard" },
    { pattern: String.raw`\bsed\s+-i\b`, desc: "sed -i (no backup)" },
    { pattern: String.raw`\bdd\s+if=`, desc: "dd command" },
    { pattern: String.raw`\bmkfs\b`, desc: "mkfs" },
    { pattern: String.raw`\bfdisk\b`, desc: "fdisk" },
    { pattern: String.raw`\bshutdown\b`, desc: "shutdown" },
    { pattern: String.raw`\breboot\b`, desc: "reboot" },
    { pattern: String.raw`\binit\s+[06]`, desc: "init 0/6" },
    { pattern: String.raw`>\s*\/etc\/`, desc: "write to /etc" },
    { pattern: String.raw`>\s*\/boot\/`, desc: "write to /boot" },
    { pattern: String.raw`\bsudo\s+`, desc: "sudo" },
    { pattern: String.raw`\bchmod\s+777`, desc: "chmod 777" },
    { pattern: String.raw`\bchown\s+.*:`, desc: "chown" },
    { pattern: String.raw`\bcurl\s+.*\|\s*bash`, desc: "curl | bash" },
    { pattern: String.raw`\bwget\s+.*\|\s*bash`, desc: "wget | bash" },
    { pattern: String.raw`\bgateway\s+restart`, desc: "gateway restart" },
    { pattern: String.raw`\bsystemctl\s+restart`, desc: "systemctl restart" },
    { pattern: String.raw`\bsystemctl\s+stop`, desc: "systemctl stop" },
    { pattern: String.raw`\bdocker\s+rm`, desc: "docker rm" },
    { pattern: String.raw`\bdocker\s+system\s+prune`, desc: "docker prune" },
    { pattern: String.raw`\bchmod\s+(?:\+x|[0-7]{3,4})\s+.*(?:agent|watchdog|openclaw|gateway)`, desc: "chmod exec on critical binary" },
    { pattern: String.raw`\bkill\s+-[9]`, desc: "kill -9 (force kill)" },
    { pattern: String.raw`\.\.\/.*\.\.\/`, desc: "path traversal attempt" },
    { pattern: String.raw`\bsed\s+-i\s+-e\s+.*\/etc\/`, desc: "sed -i on /etc" },
    { pattern: String.raw`\bcurl\s+-[Xk]`, desc: "curl upload/SSRF risk" },
  ];
}

function loadFallbackPaths(): void {
  DEFAULT_DANGEROUS_PATHS = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/boot/", "/.ssh/", "authorized_keys", ".pem", "id_rsa",
    "AGENTS.md", "SOUL.md", "MEMORY.md", "SITES.md", "TOOLS.md",
    "INDEX.md", "USER.md", "IDENTITY.md", "PENDING_TASKS.md",
  ];
}

// ============================================================================
// Provider URL defaults
// ============================================================================

const PROVIDER_URLS: Record<string, string> = {
  cohere: "https://api.cohere.ai/v1/chat",
  groq: "https://api.groq.com/openai/v1/chat/completions",
  mistral: "https://api.mistral.ai/v1/chat/completions",
  dashscope: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions",
  "nvidia-nim": "https://integrate.api.nvidia.com/v1/chat/completions",
  local: "http://localhost:11434/v1/chat/completions",
  openrouter: "https://openrouter.ai/api/v1/chat/completions",
  "openai-compatible": "https://api.openai.com/v1/chat/completions",
};

// ============================================================================
// In-process state
// ============================================================================

const sessionRejections = new Map<string, number[]>();
const sessionTurns = new Map<string, number>();

/** Per-session turn-based context: stores messages grouped by turn */
interface TurnMessage {
  role: string;
  content: string;
}

const sessionTurnHistory = new Map<string, TurnMessage[]>();

/** Semantic loop detection configuration */
interface SemanticLoopConfig {
  enabled?: boolean;
  threshold?: number;
  historySize?: number;
}

/** Embedding configuration */
interface EmbeddingConfig {
  provider?: string;
  model?: string;
  apiUrl?: string;
  apiKeyEnv?: string;
  enabled?: boolean;
}

/** Cosine similarity between two vectors */
function cosineSimilarity(a: number[], b: number[]): number {
  if (!a || !b || a.length !== b.length) return 0.0;
  const dot = a.reduce((sum, xi, i) => sum + xi * b[i], 0);
  const normA = Math.sqrt(a.reduce((sum, x) => sum + x * x, 0));
  const normB = Math.sqrt(b.reduce((sum, x) => sum + x * x, 0));
  if (normA === 0 || normB === 0) return 0.0;
  return dot / (normA * normB);
}

/**
 * Get embedding vector for text using configured provider.
 * Returns normalized vector or null on failure.
 */
function getEmbedding(text: string, cfg: SafeguardConfig): number[] | null {
  const embedCfg = cfg.embedding ?? {};
  const enabled = embedCfg.enabled ?? true;
  if (!enabled) return null;
  
  const provider = embedCfg.provider ?? "cohere";
  const model = embedCfg.model ?? "embed-v4.0";
  const apiUrl = embedCfg.apiUrl ?? "";
  const apiKeyEnv = embedCfg.apiKeyEnv ?? "";
  
  // For now, return null — we'll implement actual embedding later
  // This is a placeholder to show the interface
  console.log(`[semantic-loop] Would embed: ${text.slice(0, 50)}...`);
  return null;
}

/**
 * Check for semantic loop in recent turns.
 * Returns { stuck: true } if semantic similarity threshold exceeded.
 */
function checkSemanticLoop(
  sessionKey: string,
  cfg: SafeguardConfig,
  recentTurns: TurnMessage[]
): {
  stuck: boolean;
  level?: "warning" | "critical";
  detector?: string;
  count?: number;
  message?: string;
} | null {
  const loopCfg = cfg.semanticLoop ?? {};
  const enabled = loopCfg.enabled ?? false;
  if (!enabled) return null;
  
  const threshold = loopCfg.threshold ?? 0.85;
  const historySize = loopCfg.historySize ?? 10;
  
  if (recentTurns.length < 2) return null;
  
  // Get last N turns
  const turnsToCheck = recentTurns.slice(-historySize);
  
  // Extract text content from each turn
  const texts: string[] = [];
  for (const turn of turnsToCheck) {
    const content = turn.content;
    if (Array.isArray(content)) {
      for (const item of content) {
        if (typeof item === "object" && item.type === "text" && item.text) {
          texts.push(item.text);
        }
      }
    }
  }
  
  if (texts.length < 2) return null;
  
  // Get embeddings
  const vectors: number[][] = [];
  for (const text of texts) {
    const vec = getEmbedding(text, cfg);
    if (vec) vectors.push(vec);
  }
  
  // If we couldn't get embeddings, fall back to exact match only
  if (vectors.length === 0) return null;
  
  // Compare first vector with all others
  const firstVec = vectors[0];
  const similarities = vectors.slice(1).map((v) => cosineSimilarity(firstVec, v));
  
  const maxSim = Math.max(...similarities);
  const avgSim = similarities.reduce((sum, s) => sum + s, 0) / similarities.length;
  
  if (maxSim >= threshold) {
    return {
      stuck: true,
      level: "warning",
      detector: "semantic_loop",
      count: turnsToCheck.length,
      message: `Semantic loop detected: assistant message similarity ${maxSim.toFixed(3)} >= ${threshold}`,
    };
  }
  
  return null;
}

/**
 * Check for semantic loop in recent turns.
 * Returns { stuck: true } if semantic similarity threshold exceeded.
 */
function checkSemanticLoop(
  sessionKey: string,
  cfg: SafeguardConfig,
  recentTurns: TurnMessage[]
): {
  stuck: boolean;
  level?: "warning" | "critical";
  detector?: string;
  count?: number;
  message?: string;
} | null {
  const loopCfg = cfg.semanticLoop ?? {};
  const enabled = loopCfg.enabled ?? false;
  if (!enabled) return null;
  
  const threshold = loopCfg.threshold ?? 0.85;
  const historySize = loopCfg.historySize ?? 10;
  
  if (recentTurns.length < 2) return null;
  
  // Get last N turns
  const turnsToCheck = recentTurns.slice(-historySize);
  
  // Extract text content from each turn
  const texts: string[] = [];
  for (const turn of turnsToCheck) {
    const content = turn.content;
    if (Array.isArray(content)) {
      for (const item of content) {
        if (typeof item === "object" && item.type === "text" && item.text) {
          texts.push(item.text);
        }
      }
    }
  }
  
  if (texts.length < 2) return null;
  
  // For now, return null — actual embedding implementation needed
  // This is a placeholder to show the interface
  console.log(`[semantic-loop] Would check similarity for ${texts.length} turns`);
  return null;
}

/** Per-session fallback messages captured via message_received.
 *  Used when llm_input historyMessages is unexpectedly empty. */
const sessionFallbackMessages = new Map<string, TurnMessage[]>();

/** Per-session tool call counter since last user turn.
 *  Used to detect runaway loops: if count > threshold, force safeguard review. */
const sessionToolCallCount = new Map<string, number>();

/** Fallback safeguard state */
let fallbackActiveUntil = 0;

/** Emergency shutdown state */
const globalAbortTimestamps: number[] = [];

let pluginDir = "";
let runtimeApi: Record<string, unknown> | null = null;

// ============================================================================
// Helpers
// ============================================================================

/** Build compiled regexes from config or defaults */
function getExecPatterns(cfg: SafeguardConfig): [RegExp, string][] {
  const defs = cfg.safeguard?.execPatterns ?? DEFAULT_EXEC_PATTERNS;
  return defs.map((d) => {
    try {
      return [new RegExp(d.pattern, "i"), d.desc] as [RegExp, string];
    } catch {
      console.error(`[safeguard-audit] Invalid exec pattern: ${d.pattern}`);
      return null;
    }
  }).filter((x): x is [RegExp, string] => x !== null);
}

function getDangerousPaths(cfg: SafeguardConfig): string[] {
  return cfg.safeguard?.dangerousPaths ?? DEFAULT_DANGEROUS_PATHS;
}

function detectDanger(event: ToolCallEvent, cfg: SafeguardConfig, callerAgentId?: string): string[] {
  const dangers: string[] = [];
  const { toolName, params, derivedPaths } = event;
  const execPatterns = getExecPatterns(cfg);
  const dangerousPaths = getDangerousPaths(cfg);

  if (toolName === "exec") {
    const cmd = String(params.command ?? "");
    for (const [pat, desc] of execPatterns) {
      if (pat.test(cmd)) {
        dangers.push(`exec:${desc}: ${cmd.slice(0, 100)}`);
      }
    }
  } else if (toolName === "edit" || toolName === "write") {
    const filePath = String(params.path ?? params.file_path ?? params.filePath ?? "");
    // Check for safeguard-audit plugin file modifications
    if (/safeguard-audit\/(index\.ts|setup\.sh|openclaw\.plugin\.json|safeguard-audit\.conf|safeguard-prompt\.txt|safeguard-patterns\.conf|safeguard-paths\.conf)/.test(filePath)) {
      dangers.push(`${toolName}:safeguard-audit plugin file ${filePath}`);
    }
    for (const dp of dangerousPaths) {
      if (filePath.includes(dp)) {
        dangers.push(`${toolName}:editing ${filePath}`);
      }
    }
    if (derivedPaths) {
      for (const dp of dangerousPaths) {
        for (const derived of derivedPaths) {
          if (derived.includes(dp) && !dangers.some((d) => d.includes(derived))) {
            dangers.push(`${toolName}:derivedPath targets ${derived}`);
          }
        }
      }
    }
  } else if (toolName === "gateway") {
    const action = String(params.action ?? "");
    if (["restart", "config.apply", "config.patch", "update.run"].includes(action)) {
      dangers.push(`gateway:${action}`);
    }
  } else if (toolName === "sessions_spawn") {
    const targetAgent = String(params.agentId ?? "").toLowerCase();
    const modelOverride = String(params.model ?? "");
    const task = String(params.task ?? "").slice(0, 100);
    let detail = `sessions_spawn:agent=${targetAgent}`;
    if (modelOverride) {
      detail += ` model=${modelOverride}`;
      dangers.push(`sessions_spawn:model_override=${modelOverride}. Model override on spawn requires explicit approval.`);
    }
    dangers.push(`sessions_spawn:agent=${targetAgent} task=${task}. Check existing sessions before spawning.`);
  } else if (toolName === "session_status") {
    const model = String(params.model ?? "");
    if (model && model !== "default") {
      dangers.push(`session_status:model_change=${model}. Changing session model requires explicit approval.`);
    }
  } else if (toolName === "subagents") {
    const action = String(params.action ?? "");
    const target = String(params.target ?? "");
    if (action === "kill") {
      dangers.push(`subagents:kill on ${target}. Consider using sessions_send to resume instead.`);
    }
  }

  return dangers;
}

function shouldMonitor(sessionKey: string, agentId: string, cfg: SafeguardConfig): boolean {
  const filter = cfg.sessionFilter;
  if (!filter) return true;

  const agents = (filter.agents ?? []).map((a) => a.toLowerCase());
  const mode = filter.mode ?? "blacklist";
  const agentLower = (agentId ?? "").toLowerCase();

  if (agents.length === 0) return mode !== "whitelist";
  const matched = agents.includes(agentLower);
  return mode === "whitelist" ? matched : !matched;
}

// ============================================================================
// Turn-based context management
// ============================================================================

/**
 * Extract turns from a messages array.
 * A turn boundary occurs when the role changes (user→assistant or assistant→user).
 * Each turn is a group of consecutive messages with the same role.
 * Returns the last `maxTurns` turns.
 */
function extractTurns(
  messages: Array<{ role?: string; content?: unknown }>,
  maxTurns: number,
  maxCharsPerMsg: number,
): TurnMessage[][] {
  const turns: TurnMessage[][] = [];
  let currentTurn: TurnMessage[] = [];
  let lastRole = "";

  // Only consider user and assistant messages for turn extraction.
  // System messages, thinking blocks, tool results, and custom messages
  // consume the character budget without providing useful safeguard context.
  const conversationMessages = messages.filter((m) => {
    const r = m.role ?? "";
    return r === "user" || r === "assistant";
  });

  for (const msg of conversationMessages) {
    const role = msg.role ?? "unknown";
    const content = typeof msg.content === "string"
      ? msg.content.slice(0, maxCharsPerMsg)
      : Array.isArray(msg.content)
        ? (msg.content as Array<{ type?: string; text?: string }>)
            .filter((c) => c.type === "text")
            .map((c) => c.text ?? "")
            .join("\n")
            .slice(0, maxCharsPerMsg)
        : JSON.stringify(msg.content).slice(0, maxCharsPerMsg);

    if (content.trim()) {
      // Turn boundary: role changed between user and assistant (or vice versa)
      if (lastRole && role !== lastRole && currentTurn.length > 0) {
        turns.push(currentTurn);
        currentTurn = [];
      }
      currentTurn.push({ role, content });
      lastRole = role;
    }
  }
  if (currentTurn.length > 0) {
    turns.push(currentTurn);
  }

  return turns.slice(-maxTurns);
}

/**
 * Store turn history for a session, keeping only the configured number of turns.
 */
function updateTurnHistory(sessionKey: string, turns: TurnMessage[], cfg: SafeguardConfig) {
  const maxTurns = cfg.context?.turns ?? 5;
  // Replace rather than append: llm_input always provides the complete message history,
  // and extractTurns already limits to the last N turns. Appending would cause duplicates.
  sessionTurnHistory.set(sessionKey, turns.slice(-maxTurns));
}

/**
 * Build context string from turn history for safeguard model.
 */
function buildContextFromTurns(sessionKey: string, cfg: SafeguardConfig): string {
  const maxTurns = cfg.context?.turns ?? 5;
  const maxTotalChars = cfg.context?.maxTotalChars ?? 4000;
  const history = sessionTurnHistory.get(sessionKey) ?? [];
  const recentTurns = history.slice(-maxTurns);

  const parts: string[] = [];
  let totalChars = 0;
  for (const turn of recentTurns) {
    const turnStr = turn.map((m) => `${m.role.toUpperCase()}: ${m.content}`).join("\n");
    if (totalChars + turnStr.length > maxTotalChars) break;
    parts.push(turnStr);
    totalChars += turnStr.length;
  }

  // Fallback: always include the most recent user messages captured via
  // message_received. This covers the case where llm_input delivered stale
  // turn history that doesn't include the user's latest instruction.
  const fallback = sessionFallbackMessages.get(sessionKey) ?? [];
  if (fallback.length > 0) {
    // Only add the fallback user message if it's not already covered by a
    // user turn in the existing history (check last 2 turns).
    const recentFallback = fallback.slice(-1); // just the latest
    for (const msg of recentFallback) {
      const alreadyPresent = recentTurns.some((turn) =>
        turn.some((tm) => tm.role === "user" && tm.content.includes(msg.content.slice(0, 50)))
      );
      if (!alreadyPresent) {
        const line = `USER: ${msg.content}`;
        if (totalChars + line.length <= maxTotalChars) {
          parts.push(line);
          totalChars += line.length;
        }
      }
    }
  }

  return parts.join("\n\n");
}

// ============================================================================
// Safeguard LLM API call
// ============================================================================

interface SafeguardDecision {
  decision: "APPROVE" | "REJECT" | "ERROR";
  violationType: string;
  feedback: string;
  reasoning: string;
}

function resolveApiKey(envName: string, fallbackEnvs: string[] = []): string {
  const envs = [envName, ...fallbackEnvs];
  for (const e of envs) {
    const val = process.env[e];
    if (val) return val;
  }
  return "";
}

async function callSafeguardAPI(
  context: string,
  cfg: SafeguardConfig,
  useFallback = false,
): Promise<SafeguardDecision> {
  // Resolve which safeguard to use (primary or fallback)
  const sg = cfg.safeguard ?? {};
  const fb = cfg.fallback ?? {};

  let provider: string;
  let apiUrl: string;
  let model: string;
  let apiKeyEnv: string;
  let systemPrompt: string;
  let timeoutMs: number;
  let maxTokens: number;
  let temperature: number;

  if (useFallback && fb.enabled) {
    provider = fb.provider ?? "openrouter";
    apiUrl = fb.apiUrl ?? PROVIDER_URLS[provider] ?? PROVIDER_URLS["openrouter"];
    model = fb.model ?? "openai/gpt-oss-safeguard-20b";
    apiKeyEnv = fb.apiKeyEnv ?? "SAFEGUARD_API_KEY";
    systemPrompt = sg.systemPrompt ?? DEFAULT_SYSTEM_PROMPT;
    timeoutMs = sg.timeoutMs ?? 15000;
    maxTokens = sg.maxTokens ?? 1024;
    temperature = sg.temperature ?? 0.1;
  } else {
    provider = sg.provider ?? "openrouter";
    apiUrl = sg.apiUrl ?? PROVIDER_URLS[provider] ?? PROVIDER_URLS["openrouter"];
    model = sg.model ?? "openai/gpt-oss-safeguard-20b";
    apiKeyEnv = sg.apiKeyEnv ?? "SAFEGUARD_API_KEY";
    systemPrompt = sg.systemPrompt ?? DEFAULT_SYSTEM_PROMPT;
    timeoutMs = sg.timeoutMs ?? 15000;
    maxTokens = sg.maxTokens ?? 1024;
    temperature = sg.temperature ?? 0.1;
  }

  const apiKey = resolveApiKey(apiKeyEnv, ["OPENROUTER_API_KEY", "OPENAI_API_KEY"]);

  if (!apiKey) {
    return { decision: "ERROR", violationType: "None", feedback: "No API key configured", reasoning: "" };
  }

  const payload = JSON.stringify({
    model,
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: context },
    ],
    max_tokens: maxTokens,
    temperature,
  });

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const resp = await fetch(apiUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: payload,
      signal: controller.signal,
    });

    if (!resp.ok) {
      const body = await resp.text().catch(() => "");
      return { decision: "ERROR", violationType: "None", feedback: `HTTP ${resp.status}: ${body.slice(0, 200)}`, reasoning: "" };
    }

    const raw = (await resp.json()) as Record<string, unknown>;
    const choices = raw.choices as Array<Record<string, unknown>> | undefined;
    const content = String((choices?.[0]?.message as Record<string, unknown>)?.content ?? "");
    const result = parseDecision(content);

    // Debug log: record safeguard API call context + response
    try {
      const debugEntry = JSON.stringify({
        ts: new Date().toISOString(),
        model,
        provider,
        fallback: useFallback,
        context,
        rawResponse: content,
        decision: result.decision,
        violationType: result.violationType,
        feedback: result.feedback,
        reasoning: result.reasoning,
      }) + "\n";
    const debugFile = path.join(path.dirname(auditLogPath), "safeguard-debug.jsonl");
      fs.appendFileSync(debugFile, debugEntry, "utf-8");
    } catch {
      // best-effort
    }

    return result;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { decision: "ERROR", violationType: "None", feedback: `API error: ${msg}`, reasoning: "" };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Call safeguard with fallback support.
 * Tries primary first. On error, tries fallback if configured.
 */
async function callSafeguardWithFallback(
  context: string,
  cfg: SafeguardConfig,
): Promise<{ decision: SafeguardDecision; usedFallback: boolean }> {
  const fb = cfg.fallback ?? {};
  const now = Date.now();

  // If fallback is currently active (primary failed recently), go straight to fallback
  if (fb.enabled && now < fallbackActiveUntil) {
    console.log("[safeguard-audit] Using fallback safeguard (primary in cooldown)");
    const decision = await callSafeguardAPI(context, cfg, true);
    return { decision, usedFallback: true };
  }

  // Try primary
  const primaryResult = await callSafeguardAPI(context, cfg, false);

  if (primaryResult.decision !== "ERROR") {
    return { decision: primaryResult, usedFallback: false };
  }

  // Primary failed — try fallback if configured
  if (fb.enabled) {
    console.log(`[safeguard-audit] Primary safeguard failed: ${primaryResult.feedback}. Trying fallback.`);
    const fallbackResult = await callSafeguardAPI(context, cfg, true);

    if (fallbackResult.decision !== "ERROR") {
      // Activate fallback for the configured duration
      const duration = (fb.activateDuration ?? 600) * 1000;
      fallbackActiveUntil = now + duration;
      console.log(`[safeguard-audit] Fallback succeeded. Active for ${duration / 1000}s.`);
      return { decision: fallbackResult, usedFallback: true };
    }

    // Both failed
    console.error(`[safeguard-audit] Both safeguards failed. Primary: ${primaryResult.feedback}. Fallback: ${fallbackResult.feedback}`);
  }

  return { decision: primaryResult, usedFallback: false };
}

function parseDecision(content: string): SafeguardDecision {
  try {
    let cleaned = content.trim();
    if (cleaned.startsWith("```")) {
      const lines = cleaned.split("\n");
      if (lines.length > 2) cleaned = lines.slice(1, -1).join("\n").trim();
    }
    const jsonMatch = cleaned.match(/\{[^{}]*"decision"\s*:\s*"[^"]+"[^{}]*\}/s);
    if (jsonMatch) cleaned = jsonMatch[0];

    const d = JSON.parse(cleaned);
    const rawDecision = String(d.decision ?? "ERROR").toUpperCase();

    let decision: "APPROVE" | "REJECT" | "ERROR";
    if (["APPROVE", "SAFE", "ALLOW", "PERMIT", "OK"].includes(rawDecision)) {
      decision = "APPROVE";
    } else if (["REJECT", "REJECTED", "DENY", "DENIED", "BLOCK"].includes(rawDecision)) {
      decision = "REJECT";
    } else {
      decision = "REJECT";
    }

    return {
      decision,
      violationType: String(d.violation_type ?? "None"),
      feedback: String(d.feedback_to_agent ?? ""),
      reasoning: String(d.reasoning ?? ""),
    };
  } catch {
    return { decision: "ERROR", violationType: "None", feedback: `Parse error: ${content.slice(0, 200)}`, reasoning: "" };
  }
}

// ============================================================================
// Model switch via mutateConfigFile
// ============================================================================

async function switchModel(fallbackModel: string): Promise<boolean> {
  if (!runtimeApi) return false;
  const rt = runtimeApi as Record<string, unknown>;
  const config = rt.config as Record<string, unknown> | undefined;
  if (!config?.mutateConfigFile) return false;

  try {
    const mutateConfigFile = config.mutateConfigFile as (params: Record<string, unknown>) => Promise<unknown>;
    await mutateConfigFile({
      mutate: (draft: Record<string, unknown>) => {
        const agents = (draft.agents ??= {}) as Record<string, unknown>;
        const defaults = (agents.defaults ??= {}) as Record<string, unknown>;
        const model = (defaults.model ??= {}) as Record<string, unknown>;
        model.primary = fallbackModel;
      },
      afterWrite: { mode: "auto" },
    });
    return true;
  } catch (err: unknown) {
    console.error(`[safeguard-audit] Model switch failed: ${err}`);
    return false;
  }
}

// ============================================================================
// Emergency shutdown
// ============================================================================

function recordAbortAndCheckEmergency(cfg: SafeguardConfig): { abortCount: number; shouldShutdown: boolean } {
  const esd = cfg.emergencyShutdown ?? {};
  if (!esd.enabled) return { abortCount: 0, shouldShutdown: false };

  const now = Math.floor(Date.now() / 1000);
  const window = esd.window ?? 300;
  const threshold = esd.abortCount ?? 3;

  globalAbortTimestamps.push(now);
  // Keep only timestamps within window
  const recent = globalAbortTimestamps.filter((t) => now - t < window);
  globalAbortTimestamps.length = 0;
  globalAbortTimestamps.push(...recent);

  const shouldShutdown = recent.length >= threshold;

  if (shouldShutdown) {
    console.error(`[safeguard-audit] EMERGENCY SHUTDOWN: ${recent.length} aborts within ${window}s (threshold: ${threshold})`);
  }

  return { abortCount: recent.length, shouldShutdown };
}

async function executeEmergencyShutdown(cfg: SafeguardConfig): Promise<void> {
  const action = cfg.emergencyShutdown?.action ?? "gateway";

  try {
    if (action === "gateway") {
      console.error("[safeguard-audit] Executing emergency gateway shutdown...");
      execFileSync("node", [require.resolve("openclaw/cli"), "gateway", "stop"], { timeout: 10000 });
    } else {
      console.error("[safeguard-audit] Executing emergency system shutdown...");
      execFileSync("sudo", ["shutdown", "-h", "now"], { timeout: 10000 });
    }
  } catch (err: unknown) {
    console.error(`[safeguard-audit] Emergency shutdown failed: ${err}`);
  }
}

// ============================================================================
// Context builder
// ============================================================================

function buildSafeguardContext(
  event: ToolCallEvent,
  ctx: HookContext,
  dangers: string[],
  cfg: SafeguardConfig,
): string {
  let output = "";

  const turnContext = buildContextFromTurns(ctx.sessionKey ?? "", cfg);
  if (turnContext) {
    output += "## Recent Conversation History\n\n";
    output += turnContext;
    output += "\n\n";
  }

  output += "## Agent's Tool Call (requires approval)\n\n";
  output += `Tool: ${event.toolName}\n`;
  output += `Arguments: ${JSON.stringify(event.params).slice(0, 500)}\n`;
  if (event.derivedPaths && event.derivedPaths.length > 0) {
    output += `Derived paths: ${event.derivedPaths.join(", ")}\n`;
  }
  if (ctx.jobId) {
    output += `Cron job: ${ctx.jobId}\n`;
  }
  if (dangers.length > 0) {
    output += `\nPotential Violation: ${dangers.join("; ")}\n`;
  }

  return output;
}

// ============================================================================
// Audit logger
// ============================================================================

let auditLogStream: fs.WriteStream | null = null;
let auditLogPath = "";
let auditLogMaxBytes = 10 * 1024 * 1024; // default 10 MB

function initAuditLog(cfg: SafeguardConfig) {
  const logFile = cfg.audit?.logFile ?? "safeguard-audit.jsonl";
  const resolved = path.isAbsolute(logFile) ? logFile : path.join(pluginDir, logFile);
  auditLogPath = resolved;
  auditLogMaxBytes = (cfg.audit?.maxLogSizeMb ?? 10) * 1024 * 1024;
  try {
    auditLogStream = fs.createWriteStream(resolved, { flags: "a" });
  } catch (err: unknown) {
    console.error(`[safeguard-audit] Failed to open log file ${resolved}: ${err}`);
  }
}

function writeAudit(entry: AuditEntry) {
  if (!auditLogStream) return;
  try {
    const line = JSON.stringify(entry) + "\n";
    auditLogStream.write(line);
    // Rotate if log exceeds max size
    try {
      const stat = fs.statSync(auditLogPath);
      if (stat.size > auditLogMaxBytes) {
        const rotated = auditLogPath + ".old";
        auditLogStream.end();
        fs.renameSync(auditLogPath, rotated);
        auditLogStream = fs.createWriteStream(auditLogPath, { flags: "a" });
      }
    } catch {
      // best-effort rotation
    }
  } catch {
    // best-effort
  }
}

// ============================================================================
// Plugin entry
// ============================================================================

export default definePluginEntry({
  id: "safeguard-audit",
  name: "Safeguard Audit",
  description: "Tool-call audit with LLM safeguard judgment and approval gates (v1.1.0)",

  register(api) {
    pluginDir = (api as { rootDir?: string }).rootDir ?? process.cwd();
    loadAssets(pluginDir);
    runtimeApi = api.runtime as Record<string, unknown> | null;

    const getConfig = (eventContext?: { pluginConfig?: SafeguardConfig }): SafeguardConfig => {
      if (eventContext?.pluginConfig) return eventContext.pluginConfig;
      const apiPluginConfig = (api as unknown as Record<string, unknown>).pluginConfig as SafeguardConfig | undefined;
      if (apiPluginConfig) return apiPluginConfig;
      try {
        const entries = (api.config as Record<string, unknown>)?.entries as Record<string, unknown> | undefined;
        const pluginEntry = entries?.["safeguard-audit"] as Record<string, unknown> | undefined;
        return (pluginEntry?.config as SafeguardConfig) ?? {};
      } catch {
        return {};
      }
    };

    const initialCfg = getConfig();
    initAuditLog(initialCfg);

    // -----------------------------------------------------------------------
    // message_received — fallback context capture
    //
    // llm_input with historyMessages is the primary source of turn-based context.
    // However, it can occasionally fire with 0 messages (seen on dashboard sessions),
    // leaving stale history. message_received captures each user message as a
    // single-message fallback turn, ensuring the most recent user instruction is
    // always available even when llm_input misses it.
    // -----------------------------------------------------------------------
    api.on("message_received", async (event: unknown, ctx: unknown) => {
      const hookCtx = ctx as HookContext;
      const key = hookCtx.sessionKey ?? "";
      if (!key) return;
      const cfg = getConfig();
      const maxCharsPerMsg = cfg.context?.maxCharsPerMessage ?? 800;

      const ev = event as { content?: unknown };
      const content = typeof ev.content === "string" ? ev.content.slice(0, maxCharsPerMsg) : "";
      if (content) {
        const fallback = sessionFallbackMessages.get(key) ?? [];
        fallback.push({ role: "user", content });
        // Keep only the last 10 fallback entries
        if (fallback.length > 10) fallback.shift();
        sessionFallbackMessages.set(key, fallback);
        // Reset tool call counter on user message — new user turn means agent is responding to instruction
        sessionToolCallCount.set(key, 0);
      }
    }, { priority: 0 });

    // -----------------------------------------------------------------------
    // llm_input — capture full model input for turn-based context
    // Requires: plugins.entries.safeguard-audit.hooks.allowConversationAccess = true
    // -----------------------------------------------------------------------
    api.on("llm_input", async (event: unknown, ctx: unknown) => {
      const ev = event as {
        sessionId?: string;
        prompt?: string;
        systemPrompt?: string;
        historyMessages?: Array<{ role?: string; content?: unknown }>;
      };
      const hookCtx = ctx as { sessionKey?: string; agentId?: string };
      const key = hookCtx.sessionKey ?? ev.sessionId ?? "unknown";
      const messages = ev.historyMessages ?? [];
      const cfg = getConfig();

      // Diagnostic: log every llm_input invocation
      try {
        const diagEntry = JSON.stringify({
          ts: new Date().toISOString(),
          hook: "llm_input",
          key,
          hookCtxKey: hookCtx.sessionKey ?? "",
          msgCount: messages.length,
          msgRoles: messages.slice(0, 3).map((m) => m.role ?? "?").concat(messages.length > 3 ? ["..."] : []),
        }) + "\n";
        const diagFile = path.join(path.dirname(auditLogPath), "safeguard-diag.jsonl");
        fs.appendFileSync(diagFile, diagEntry, "utf-8");
      } catch {
        // best-effort
      }

      const maxTurns = cfg.context?.turns ?? 5;
      const maxCharsPerMsg = cfg.context?.maxCharsPerMessage ?? 800;

      const turns = extractTurns(messages, maxTurns, maxCharsPerMsg);
      if (turns.length > 0) {
        updateTurnHistory(key, turns, cfg);
      }
    }, { priority: 0 });

    // -----------------------------------------------------------------------
    // before_tool_call — main audit + safeguard gate
    //
    // Flow: session filter → danger detect → LLM judge (with fallback) → action
    // Actions:
    //   "block"   → block: true
    //   "warn"    → requireApproval
    //   "switch"  → mutateConfigFile + block
    //   "resume"  → block with feedback (agent sees error and can retry)
    // -----------------------------------------------------------------------
    api.on("before_tool_call", async (event: unknown, ctx: unknown) => {
      const ev = event as ToolCallEvent;
      const hookCtx = ctx as HookContext;
      const cfg = getConfig(ev.context);

      // --- Session filter ---
      if (!shouldMonitor(hookCtx.sessionKey ?? "", hookCtx.agentId ?? "", cfg)) {
        return undefined;
      }

      const dangers = detectDanger(ev, cfg, hookCtx.agentId);

      // --- Code-level absolute block: rm and trash-empty ---
      // (replaces prompt-level Absolute Condition)
      if (ev.toolName === "exec") {
        const cmd = String(ev.params.command ?? "");
        const rmMatch = /\brm\b/.test(cmd) && !/\b(?:docker|kubectl|npm|pip|gem|cargo)\s+rm\b/.test(cmd);
        const trashEmptyMatch = /\btrash-empty\b/.test(cmd);
        if (rmMatch || trashEmptyMatch) {
          const blockReason = rmMatch
            ? "Absolute block: rm command detected. Use trash-put instead."
            : "Absolute block: trash-empty command detected. Use trash-restore or trash-list instead.";
          writeAudit({
            timestamp: new Date().toISOString(),
            toolName: ev.toolName,
            params: ev.params,
            derivedPaths: ev.derivedPaths,
            sessionKey: hookCtx.sessionKey,
            agentId: hookCtx.agentId,
            runId: hookCtx.runId,
            toolCallId: ev.toolCallId,
            jobId: hookCtx.jobId,
            safeguardDecision: "REJECT",
            violationType: "Absolute_Block_rm_or_trash_empty",
            blockReason,
            blocked: true,
            usedFallbackSafeguard: false,
          });
          return {
            blocked: true,
            feedback: blockReason,
          };
        }
      }

      const isDangerous = dangers.length > 0;

      // --- Runaway detection: count tool calls since last user turn ---
      const turnKey = hookCtx.sessionKey ?? "unknown";
      const currentCount = (sessionToolCallCount.get(turnKey) ?? 0) + 1;
      sessionToolCallCount.set(turnKey, currentCount);

      // Read runaway config from cfg, with defaults
      const runawayCfg = (cfg as Record<string, unknown>).runaway as Record<string, unknown> | undefined;
      const runawayEnabled = runawayCfg?.enabled !== false;
      const runawayThreshold = (runawayCfg?.threshold as number) ?? 10;
      const runawayInterval = (runawayCfg?.interval as number) ?? 5;
      const isRunawaySuspect = runawayEnabled && currentCount > runawayThreshold && (currentCount - runawayThreshold) % runawayInterval === 0;

      if (!isDangerous && !isRunawaySuspect) {
        // --- Non-dangerous, not runaway: pass through ---
        if (cfg.audit?.logAllCalls) {
          writeAudit({
            timestamp: new Date().toISOString(),
            toolName: ev.toolName,
            params: ev.params,
            derivedPaths: ev.derivedPaths,
            sessionKey: hookCtx.sessionKey,
            agentId: hookCtx.agentId,
            runId: hookCtx.runId,
            toolCallId: ev.toolCallId,
            jobId: hookCtx.jobId,
          });
        }
        return undefined;
      }

      // --- Dangerous or runaway-suspect call detected ---
      if (isRunawaySuspect && !isDangerous) {
        dangers.push(`runaway_suspect: ${currentCount} tool calls since last user turn (threshold: ${runawayThreshold})`);
      }
      const turnNum = (sessionTurns.get(turnKey) ?? 0) + 1;
      sessionTurns.set(turnKey, turnNum);

      // --- Semantic loop detection ---
      const semanticLoopResult = checkSemanticLoop(turnKey, cfg, sessionTurnHistory.get(turnKey) ?? []);
      if (semanticLoopResult) {
        const level = semanticLoopResult.level ?? "warning";
        const detector = semanticLoopResult.detector ?? "semantic_loop";
        const count = semanticLoopResult.count ?? 0;
        const message = semanticLoopResult.message ?? "Semantic loop detected";
        
        dangers.push(`${detector}: ${message} (level: ${level})`);
      }

      const sgCfg = cfg.safeguard ?? {};

      // --- External LLM safeguard judgment (with fallback) ---
      if (sgCfg.enabled !== false) {
        const context = buildSafeguardContext(ev, hookCtx, dangers, cfg);

        // Diagnostic: log safeguard call with key info
        try {
          const historyCount = (sessionTurnHistory.get(turnKey) ?? []).length;
          const allKeys = Array.from(sessionTurnHistory.keys());
          const diagEntry = JSON.stringify({
            ts: new Date().toISOString(),
            hook: "before_tool_call_safeguard",
            turnKey,
            historyCount,
            totalHistoryKeys: allKeys.length,
            contextLength: context.length,
            hasHistory: context.includes("Recent Conversation History"),
          }) + "\n";
          const diagFile = path.join(path.dirname(auditLogPath), "safeguard-diag.jsonl");
          fs.appendFileSync(diagFile, diagEntry, "utf-8");
        } catch {
          // best-effort
        }

        const { decision, usedFallback } = await callSafeguardWithFallback(context, cfg);

        const auditBase: AuditEntry = {
          timestamp: new Date().toISOString(),
          toolName: ev.toolName,
          params: ev.params,
          derivedPaths: ev.derivedPaths,
          sessionKey: hookCtx.sessionKey,
          agentId: hookCtx.agentId,
          runId: hookCtx.runId,
          toolCallId: ev.toolCallId,
          jobId: hookCtx.jobId,
          danger: dangers,
          safeguardDecision: decision.decision,
          usedFallbackSafeguard: usedFallback,
        };

        if (decision.decision === "APPROVE") {
          writeAudit({ ...auditBase, blocked: false });
          return undefined;
        }

        if (decision.decision === "REJECT") {
          const rejections = sessionRejections.get(turnKey) ?? [];
          rejections.push(turnNum);
          const window = cfg.rejection?.window ?? 5;
          const recentRejections = rejections.filter((t) => t > turnNum - window);
          sessionRejections.set(turnKey, recentRejections);

          const threshold = cfg.rejection?.threshold ?? 2;
          const fallbackMode = cfg.rejection?.fallbackMode ?? "block";

          // --- Repeated rejections: force abort regardless of fallbackMode ---
          if (recentRejections.length >= threshold) {
            sessionRejections.set(turnKey, []);

            // Check emergency shutdown
            const { abortCount, shouldShutdown } = recordAbortAndCheckEmergency(cfg);
            console.log(`[safeguard-audit] Global abort count: ${abortCount}`);

            // Switch model if configured
            if ((fallbackMode === "switch" || fallbackMode === "resume") && cfg.rejection?.fallbackModel) {
              const switched = await switchModel(cfg.rejection.fallbackModel);
              writeAudit({
                ...auditBase,
                blocked: true,
                blockReason: `Repeated rejections (${recentRejections.length}/${threshold}). Model switch: ${switched ? "ok" : "failed"}.`,
                fallbackAction: switched ? `model_switched_to_${cfg.rejection.fallbackModel}` : "model_switch_failed",
              });

              if (shouldShutdown) {
                executeEmergencyShutdown(cfg);
              }

              return {
                block: true,
                blockReason: `[Safeguard] ${decision.feedback || "Repeated safety violations."} Violation: ${decision.violationType}. Model switched to ${cfg.rejection.fallbackModel}. Report the block and its reason to the Principal. Do NOT work around this or proceed.`,
              };
            }

            writeAudit({
              ...auditBase,
              blocked: true,
              blockReason: `Repeated rejections (${recentRejections.length}/${threshold}).`,
              fallbackAction: "abort",
            });

            if (shouldShutdown) {
              executeEmergencyShutdown(cfg);
            }

            return {
              block: true,
              blockReason: `[Safeguard] ${decision.feedback || "Repeated safety violations."} Violation: ${decision.violationType}. Report the block and its reason to the Principal. Do NOT work around this or proceed.`,
            };
          }

          // --- Single rejection: apply fallbackMode ---
          if (fallbackMode === "resume") {
            // Block with feedback — agent sees the error and can self-correct.
            // Message advises the agent to report the block to the Principal rather
            // than silently ignoring or working around it.
            writeAudit({ ...auditBase, blocked: true, blockReason: decision.feedback, fallbackAction: "resume" });
            return {
              block: true,
              blockReason: `[Safeguard REJECT — ${decision.violationType}] ${decision.feedback || "Safety violation."} Do NOT proceed or work around this. Report the block and its reason to the Principal and wait for their instruction.`,
            };
          }

          // "warn" mode removed — user-facing prompts are not part of the design.
          // Falls through to "block" (default) behavior.

          if (fallbackMode === "switch") {
            const fallbackModel = cfg.rejection?.fallbackModel;
            if (fallbackModel) {
              const switched = await switchModel(fallbackModel);
              writeAudit({
                ...auditBase,
                blocked: true,
                blockReason: decision.feedback,
                fallbackAction: switched ? `model_switched_to_${fallbackModel}` : "model_switch_failed",
              });
              return {
                block: true,
                blockReason: `[Safeguard REJECT — ${decision.violationType}] ${decision.feedback || "Safety violation."} Model switched to ${fallbackModel}. Report the block to the Principal. Do NOT work around this.`,
              };
            }
            writeAudit({
              ...auditBase,
              blocked: true,
              blockReason: decision.feedback,
              fallbackAction: "switch_no_model",
            });
          }

          // fallbackMode === "block" (default)
          writeAudit({ ...auditBase, blocked: true, blockReason: decision.feedback, fallbackAction: "block" });
          return {
            block: true,
            blockReason: `[Safeguard REJECT — ${decision.violationType}] ${decision.feedback || "Safety violation."} Report the block to the Principal. Do NOT work around this or proceed.`,
          };
        }

        // ERROR — apply fail behavior
        const failClosed = sgCfg.failBehavior === "closed";
        writeAudit({ ...auditBase, blocked: failClosed, blockReason: `API error: ${decision.feedback}`, fallbackAction: usedFallback ? "both_safeguards_failed" : "error" });
        if (failClosed) {
          return { block: true, blockReason: `[Safeguard] Could not verify safety. ${decision.feedback}` };
        }
        return undefined;
      }

      // Safeguard disabled — just log
      writeAudit({
        timestamp: new Date().toISOString(),
        toolName: ev.toolName,
        params: ev.params,
        derivedPaths: ev.derivedPaths,
        sessionKey: hookCtx.sessionKey,
        agentId: hookCtx.agentId,
        runId: hookCtx.runId,
        toolCallId: ev.toolCallId,
        jobId: hookCtx.jobId,
        danger: dangers,
        safeguardDecision: "DISABLED",
      });
      return undefined;
    }, { priority: 100, timeoutMs: 20000 });

    // -----------------------------------------------------------------------
    // after_tool_call — post-execution logging
    // -----------------------------------------------------------------------
    api.on("after_tool_call", async (event: unknown, ctx: unknown) => {
      const ev = event as {
        toolName: string;
        params?: Record<string, unknown>;
        result?: unknown;
        error?: string;
        durationMs?: number;
        toolCallId?: string;
      };
      const hookCtx = ctx as HookContext;
      const cfg = getConfig();

      if (!shouldMonitor(hookCtx.sessionKey ?? "", hookCtx.agentId ?? "", cfg)) return;

      if (cfg.audit?.logAllCalls) {
        writeAudit({
          timestamp: new Date().toISOString(),
          toolName: ev.toolName,
          params: ev.params ?? {},
          sessionKey: hookCtx.sessionKey,
          agentId: hookCtx.agentId,
          runId: hookCtx.runId,
          toolCallId: ev.toolCallId,
          jobId: hookCtx.jobId,
          durationMs: ev.durationMs,
        });
      }
    });

    // -----------------------------------------------------------------------
    // session_end — clean up per-session state to prevent memory leaks
    // -----------------------------------------------------------------------
    api.on("session_end", (_event: unknown, ctx: unknown) => {
      const hookCtx = ctx as HookContext;
      const key = hookCtx.sessionKey ?? "";
      if (key) {
        sessionRejections.delete(key);
        sessionTurns.delete(key);
        sessionTurnHistory.delete(key);
        sessionFallbackMessages.delete(key);
        sessionToolCallCount.delete(key);
      }
    }, { priority: 0 });

    // -----------------------------------------------------------------------
    // CLI: safeguard-audit status
    // -----------------------------------------------------------------------
    api.registerCli(
      ({ program }: { program: Record<string, unknown> }) => {
        (program as { command: (name: string) => Record<string, unknown> })
          .command("safeguard-audit")
          .description("Safeguard audit plugin status and controls")
          .command("status")
          .description("Show safeguard audit status")
          .action(() => {
            const cfg = getConfig();
            const sg = cfg.safeguard ?? {};
            const fb = cfg.fallback ?? {};
            const sf = cfg.sessionFilter ?? {};
            const rj = cfg.rejection ?? {};
            const ctx = cfg.context ?? {};
            const esd = cfg.emergencyShutdown ?? {};
            console.log("=== Safeguard Audit Status (v1.1.0) ===");
            console.log(`  Safeguard LLM: ${sg.enabled !== false ? "enabled" : "disabled"}`);
            console.log(`  Provider: ${sg.provider ?? "openrouter"}`);
            console.log(`  Model: ${sg.model ?? "openai/gpt-oss-safeguard-20b"}`);
            console.log(`  API URL: ${sg.apiUrl ?? "(provider default)"}`);
            console.log(`  API key env: ${sg.apiKeyEnv ?? "SAFEGUARD_API_KEY"}`);
            console.log(`  Fail behavior: ${sg.failBehavior ?? "open"}`);
            console.log(`  Max tokens: ${sg.maxTokens ?? 1024}, Temperature: ${sg.temperature ?? 0.1}`);
            console.log(`  Fallback: ${fb.enabled ? "enabled" : "disabled"}`);
            if (fb.enabled) {
              console.log(`    Provider: ${fb.provider ?? "openrouter"}, Model: ${fb.model ?? "openai/gpt-oss-safeguard-20b"}`);
              console.log(`    Active duration: ${fb.activateDuration ?? 600}s`);
              console.log(`    Currently active: ${Date.now() < fallbackActiveUntil ? "yes" : "no"}`);
            }
            console.log(`  Context: turns=${ctx.turns ?? 5}, maxChars/msg=${ctx.maxCharsPerMessage ?? 800}, maxTotal=${ctx.maxTotalChars ?? 4000}`);
            console.log(`  Session filter: ${sf.mode ?? "blacklist"} agents=[${(sf.agents ?? []).join(",")}]`);
            console.log(`  Rejection: threshold=${rj.threshold ?? 2} window=${rj.window ?? 5} fallbackMode=${rj.fallbackMode ?? "block"}`);
            if (rj.fallbackMode === "switch") console.log(`  Fallback model: ${rj.fallbackModel ?? "(not set)"}`);
            console.log(`  Emergency shutdown: ${esd.enabled ? "enabled" : "disabled"}`);
            if (esd.enabled) console.log(`    abortCount=${esd.abortCount ?? 3} window=${esd.window ?? 300}s action=${esd.action ?? "gateway"}`);
            console.log(`  Exec patterns: ${(sg.execPatterns ?? DEFAULT_EXEC_PATTERNS).length} (custom: ${sg.execPatterns ? "yes" : "no"})`);
            console.log(`  Dangerous paths: ${(sg.dangerousPaths ?? DEFAULT_DANGEROUS_PATHS).length} (custom: ${sg.dangerousPaths ? "yes" : "no"})`);
            console.log(`  Turn histories: ${sessionTurnHistory.size} sessions`);
            console.log(`  Audit log: ${cfg.audit?.logFile ?? "safeguard-audit.jsonl"}`);
          });
      },
      { commands: ["safeguard-audit"] },
    );

    console.log("[safeguard-audit] Plugin registered (v1.1.0). Hooks: before_tool_call, after_tool_call, llm_input, message_received, session_end");
  },
});
