/**
 * Idempotently seed the official TRON DAO HackerOne program (h1-tron_dao) into
 * the local SQLite database for real-world Java and JavaScript/TypeScript testing.
 *
 * Scopes:
 *   - polyglot (default): tronprotocol/java-tron (Java) + tronprotocol/tronweb (TypeScript/JavaScript)
 *   - java:               tronprotocol/java-tron only (strict HackerOne single-repo scope)
 *   - js:                 tronprotocol/tronweb only (TypeScript/JavaScript SDK)
 */
import "dotenv/config";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import Database from "better-sqlite3";

export const TRONDAO_PROGRAM_ID = "h1-tron_dao";
export const TRONDAO_PROVIDER = "hackerone";
export const TRONDAO_HANDLE = "tron_dao";
export const TRONDAO_NAME = "TRON DAO";
export const TRONDAO_URL = "https://hackerone.com/tron_dao";
export const TRONDAO_JAVA_REPO = "https://github.com/tronprotocol/java-tron";
export const TRONDAO_JS_REPO = "https://github.com/tronprotocol/tronweb";

export type TronDaoScopeMode = "polyglot" | "java" | "js";

export interface TronDaoScopeAsset {
  assetType: "SOURCE_CODE";
  eligibleForBounty: true;
  assetIdentifier: string;
  instruction: string;
}

export interface TronDaoProgramRecord {
  id: string;
  provider: "hackerone";
  providerProgramId: string;
  name: string;
  url: string;
  scopeSummary: string;
  rewardMinCents: number;
  rewardMaxCents: number;
  currency: string;
  responseEfficiency: number;
  status: "active";
  requiresSignal: boolean;
  discoveredAt: number;
  updatedAt: number;
}

export function buildTronDaoScopes(mode: TronDaoScopeMode = "polyglot"): TronDaoScopeAsset[] {
  const javaAsset: TronDaoScopeAsset = {
    assetType: "SOURCE_CODE",
    eligibleForBounty: true,
    assetIdentifier: TRONDAO_JAVA_REPO,
    instruction: "Official TRON DAO HackerOne Java protocol implementation (tronprotocol/java-tron)",
  };
  const jsAsset: TronDaoScopeAsset = {
    assetType: "SOURCE_CODE",
    eligibleForBounty: true,
    assetIdentifier: TRONDAO_JS_REPO,
    instruction: "Official TronProtocol TypeScript/JavaScript SDK (tronprotocol/tronweb)",
  };
  if (mode === "java") return [javaAsset];
  if (mode === "js") return [jsAsset];
  return [javaAsset, jsAsset];
}

export function buildTronDaoProgramRecord(
  mode: TronDaoScopeMode = "polyglot",
  nowSec = Math.floor(Date.now() / 1000),
): TronDaoProgramRecord {
  const scopes = buildTronDaoScopes(mode);
  const rationaleByMode: Record<TronDaoScopeMode, string> = {
    polyglot: "TRON DAO official Java node (java-tron) and TypeScript/JavaScript SDK (tronweb) for polyglot Java + JS/TS auditing",
    java: "TRON DAO official HackerOne Java protocol node (java-tron)",
    js: "Official TronProtocol TypeScript/JavaScript SDK (tronweb)",
  };
  const scopeSummary = JSON.stringify({
    scopes,
    assessment: {
      opportunityScore: 88,
      tier: "high",
      rationale: rationaleByMode[mode],
      rubric: {
        techStackMatch: 3,
        sourceCodeQuality: 3,
        scopeBreadth: mode === "polyglot" ? 2 : 1,
      },
    },
  });
  return {
    id: TRONDAO_PROGRAM_ID,
    provider: TRONDAO_PROVIDER,
    providerProgramId: TRONDAO_HANDLE,
    name: TRONDAO_NAME,
    url: TRONDAO_URL,
    scopeSummary,
    rewardMinCents: 50_000,
    rewardMaxCents: 100_000_000,
    currency: "USD",
    responseEfficiency: 0.85,
    status: "active",
    requiresSignal: false,
    discoveredAt: nowSec,
    updatedAt: nowSec,
  };
}

export function seedTronDaoProgram(options: { dbPath?: string; mode?: TronDaoScopeMode } = {}): {
  dbPath: string;
  mode: TronDaoScopeMode;
  record: TronDaoProgramRecord;
} {
  const mode: TronDaoScopeMode = options.mode ?? "polyglot";
  const dbPath = resolve(
    process.env.PROJECT_ROOT || process.cwd(),
    options.dbPath || process.env.DB_PATH || "data/bounty.db",
  );
  const record = buildTronDaoProgramRecord(mode);
  const db = new Database(dbPath, { fileMustExist: true });
  try {
    db.prepare(
      `INSERT INTO security_programs (
        id, provider, provider_program_id, name, url, scope_summary,
        reward_min_cents, reward_max_cents, currency, response_efficiency,
        status, requires_signal, discovered_at, updated_at
      ) VALUES (
        @id, @provider, @providerProgramId, @name, @url, @scopeSummary,
        @rewardMinCents, @rewardMaxCents, @currency, @responseEfficiency,
        @status, @requiresSignal, @discoveredAt, @updatedAt
      )
      ON CONFLICT(id) DO UPDATE SET
        provider = excluded.provider,
        provider_program_id = excluded.provider_program_id,
        name = excluded.name,
        url = excluded.url,
        scope_summary = excluded.scope_summary,
        reward_min_cents = excluded.reward_min_cents,
        reward_max_cents = excluded.reward_max_cents,
        currency = excluded.currency,
        response_efficiency = excluded.response_efficiency,
        status = excluded.status,
        requires_signal = excluded.requires_signal,
        updated_at = excluded.updated_at`,
    ).run({
      ...record,
      requiresSignal: record.requiresSignal ? 1 : 0,
    });
  } finally {
    db.close();
  }
  return { dbPath, mode, record };
}

function parseArgs(argv: string[]): { mode: TronDaoScopeMode; dbPath?: string; help: boolean } {
  let mode: TronDaoScopeMode = "polyglot";
  let dbPath: string | undefined;
  let help = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--scope") {
      const val = argv[++i];
      if (val !== "polyglot" && val !== "java" && val !== "js") {
        throw new Error(`Invalid --scope value "${val ?? ""}". Use polyglot, java, or js.`);
      }
      mode = val;
    } else if (arg === "--db") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) throw new Error("Missing value for --db");
      dbPath = val;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return { mode, dbPath, help };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(
      "Usage: node --import tsx scripts/seed-trondao.ts [--scope polyglot|java|js] [--db path/to/bounty.db]",
    );
    process.exit(0);
  }
  const result = seedTronDaoProgram({ dbPath: args.dbPath, mode: args.mode });
  const scopes = buildTronDaoScopes(result.mode).map((s) => s.assetIdentifier);
  console.log(`Seeded ${result.record.id} (${result.record.name}) [${result.mode}] into ${result.dbPath}`);
  console.log(`Authorized source repositories: ${scopes.join(", ")}`);
  console.log("Run investigation: HACKERONE_ENABLED=true bash scripts/run-one-bounty.sh --program h1-tron_dao --timeout-min 60");
}
