import { execFile } from "node:child_process";
import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";

interface BootstrapFile {
  name?: string;
  path?: string;
  missing?: boolean;
  content?: string;
}

interface AgentEntry {
  id?: string;
  workspace?: string;
  default?: boolean;
  [key: string]: unknown;
}

interface AgentsConfig {
  entries?: Record<string, AgentEntry>;
  list?: AgentEntry[];
  defaults?: { workspace?: string };
  ownership?: string;
}

interface BriefEvent {
  type?: string;
  action?: string;
  context?: {
    workspaceDir?: string;
    bootstrapFiles?: BootstrapFile[];
    sessionKey?: string;
    agentId?: string;
    cfg?: {
      session?: { mainKey?: string };
      agents?: AgentsConfig;
    };
  };
}

const run = promisify(execFile);
const briefName = "BRIGADE-BRIEF.md";
const routingMarkers = new Set<string>(["agent", "channel", "cron", "direct", "dm", "group", "subagent", "unknown"]);

function isDirectSession(sessionKey: unknown, mainKey: string | undefined): boolean {
  if (typeof sessionKey !== "string") return false;
  const [scope, agent, ...route] = sessionKey.split(":");
  if (scope !== "agent" || !/^[a-z0-9_-]+$/.test(agent ?? "")) return false;
  if (route.join(":") === mainKey?.trim().toLowerCase()) return false;

  // Accept the canonical per-peer, per-channel-peer and per-account-channel-peer shapes.
  const peer = route.pop();
  const kind = route.pop();
  return kind === "direct" && /^[a-zA-Z0-9+_.@-]+$/.test(peer ?? "") &&
    route.length <= 2 && route.every((part) => /^[a-z0-9_-]+$/.test(part) && !routingMarkers.has(part));
}

// Match OpenClaw's roster lookup normalization for configured IDs.
function normalizeRosterId(id: unknown): string | undefined {
  if (typeof id !== "string") return;
  const trimmed = id.trim();
  const lowercase = trimmed.toLowerCase();
  if (/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(trimmed)) return lowercase;
  return lowercase.replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64) || "main";
}

function configuredWorkspace(agents: AgentsConfig | undefined, agentId: string | undefined): string | undefined {
  if (!agents) return;
  const { entries, list, defaults, ownership } = agents;
  if (entries === undefined && list === undefined) {
    if (agentId === "main") return defaults?.workspace;
    return;
  }

  const roster = entries !== undefined
    ? Object.entries(entries ?? {}).map(([id, entry]) => ({ ...entry, id }))
    : list;
  if (!Array.isArray(roster)) return;
  const matches = roster.filter((entry) => normalizeRosterId(entry?.id) === agentId);
  if (matches.length !== 1) return;
  const [agent] = matches;
  if (agent.workspace?.trim()) return agent.workspace;

  // Only the legacy default owner uses the configured defaults root itself.
  const defaultOwners = roster.filter((entry) => entry?.default === true);
  if (roster.length === 1 || (ownership !== "explicit" && defaultOwners.length === 1 &&
    defaultOwners[0] === agent)) return defaults?.workspace;
}

async function readBrief(workspaceDir: string, deadlineAt: number): Promise<string> {
  if (await realpath(workspaceDir) !== workspaceDir) return "";
  const brigadeDir = join(workspaceDir, ".brigade");
  if (!(await lstat(brigadeDir)).isDirectory()) return "";
  const config = await lstat(join(brigadeDir, "config.json"));
  const remainingMs = Math.floor(deadlineAt - performance.now());
  if (!config.isFile() || remainingMs <= 0) return "";

  const { stdout } = await run("brigade", ["work", "brief", "--target", workspaceDir], {
    timeout: remainingMs,
    killSignal: "SIGKILL",
    maxBuffer: 64 * 1024,
    env: {
      ...process.env,
      BRIGADE_WORK_BRIEF_SECTION_TIMEOUT: "0.75",
      BRIGADE_WORK_BRIEF_BUDGET: "3",
    },
  });
  return stdout.split(/\r?\n/, 40).join("\n").trimEnd();
}

export default async function brigadeBrief(event: BriefEvent): Promise<void> {
  if (event.type !== "agent" || event.action !== "bootstrap") return;

  const { workspaceDir, bootstrapFiles, sessionKey, agentId, cfg } = event.context ?? {};
  if (typeof workspaceDir !== "string" || !isAbsolute(workspaceDir) || !Array.isArray(bootstrapFiles)) return;
  if (typeof sessionKey !== "string") return;
  if (!isDirectSession(sessionKey, cfg?.session?.mainKey)) return;
  if (agentId !== sessionKey.split(":")[1]) return;

  // OpenClaw strips root memory for shared runs even if the session key looks direct.
  const rootMemory = join(workspaceDir, "MEMORY.md");
  if (!bootstrapFiles.some((file) => file?.name === "MEMORY.md" && file.path === rootMemory &&
    file.missing === false)) return;

  // A separate execution project receives a second bootstrap event.
  const primary = configuredWorkspace(cfg?.agents, agentId)?.trim();
  if (!primary || !isAbsolute(primary) || primary.split(/[\\/]/).includes("..") ||
    resolve(primary) !== workspaceDir) return;

  const path = join(workspaceDir, briefName);
  const hasBrief = (): boolean => bootstrapFiles.some((file) => file?.path === path);
  if (hasBrief()) return;

  const timeoutMs = 5_000;
  const deadlineAt = performance.now() + timeoutMs;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<string>((resolve) => {
    timer = setTimeout(() => resolve(""), timeoutMs);
  });

  try {
    const content = await Promise.race([readBrief(workspaceDir, deadlineAt), deadline]);
    if (content && !hasBrief()) {
      bootstrapFiles.push({ name: briefName, path, content, missing: false });
    }
  } catch {
    // Missing inputs and failed commands leave the bootstrap context untouched.
  } finally {
    clearTimeout(timer);
  }
}
