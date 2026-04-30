// TzKT indexer client. Used for fast balance lookup during the address scan.
// We don't sign or send through TzKT — only read.
// API docs: https://api.tzkt.io
//
// Goal: hit TzKT as little as possible. The public endpoint rate-limits hard,
// so we batch via /v1/accounts?address.in=... — one request for the whole
// scan instead of one per address.

const DEFAULT_BASE_URL = "https://api.tzkt.io/v1";

export interface AccountInfo {
  address: string;
  balanceMutez: number;
  balanceTez: number;
  revealed: boolean;
  type: string;
  numTransactions: number;
  firstActivity?: string;
  lastActivity?: string;
}

interface TzktAccountResponse {
  address?: string;
  type?: string;
  balance?: number;
  revealed?: boolean;
  numTransactions?: number;
  firstActivityTime?: string;
  lastActivityTime?: string;
}

const SELECT_FIELDS =
  "address,type,balance,revealed,numTransactions,firstActivityTime,lastActivityTime";

// Sleep helper for retry backoff.
function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// Single fetch with 429-aware retry. Honors Retry-After when present.
async function fetchWithBackoff(
  url: string,
  maxAttempts = 5,
): Promise<Response> {
  let attempt = 0;
  while (true) {
    const res = await fetch(url);
    if (res.status !== 429) return res;
    attempt++;
    if (attempt >= maxAttempts) return res;
    const retryAfter = res.headers.get("retry-after");
    const waitMs = retryAfter
      ? Number(retryAfter) * 1000
      : Math.min(8000, 500 * 2 ** (attempt - 1));
    await sleep(waitMs);
  }
}

// Batch lookup. TzKT accepts `address.in=a,b,c` and returns one entry per
// matched address (omitting empty ones), so we reconstruct order ourselves
// and fill in zero-balance entries for any missing addresses.
async function fetchAccountsBatch(
  addresses: string[],
  baseUrl: string,
): Promise<AccountInfo[]> {
  if (addresses.length === 0) return [];

  const params = new URLSearchParams({
    "address.in": addresses.join(","),
    select: SELECT_FIELDS,
    limit: String(Math.max(addresses.length, 100)),
  });
  const url = `${baseUrl}/accounts?${params.toString()}`;
  const res = await fetchWithBackoff(url);

  if (!res.ok) {
    throw new Error(`tzkt: HTTP ${res.status} for ${url}`);
  }

  const data = (await res.json()) as TzktAccountResponse[];
  const byAddr = new Map<string, TzktAccountResponse>();
  for (const row of data) {
    if (row.address) byAddr.set(row.address, row);
  }

  return addresses.map((addr) => {
    const row = byAddr.get(addr);
    const balanceMutez = row?.balance ?? 0;
    return {
      address: addr,
      balanceMutez,
      balanceTez: balanceMutez / 1_000_000,
      revealed: row?.revealed ?? false,
      type: row?.type ?? "empty",
      numTransactions: row?.numTransactions ?? 0,
      firstActivity: row?.firstActivityTime,
      lastActivity: row?.lastActivityTime,
    };
  });
}

// Public entry point: fetch many addresses, splitting into chunks small enough
// to keep URL length sane. Sequential — never parallel — to be polite to TzKT.
export async function fetchAccountsParallel(
  addresses: string[],
  baseUrl: string = DEFAULT_BASE_URL,
  // Kept the parameter name for call-site stability; ignored. Always sequential.
  _concurrency = 1,
): Promise<AccountInfo[]> {
  void _concurrency;
  const CHUNK = 50; // 50 tz1's = ~1850 URL chars; well under any limit.
  const out: AccountInfo[] = [];
  for (let i = 0; i < addresses.length; i += CHUNK) {
    const slice = addresses.slice(i, i + CHUNK);
    try {
      const part = await fetchAccountsBatch(slice, baseUrl);
      out.push(...part);
    } catch (err) {
      console.error(`tzkt batch failed (offset ${i})`, err);
      for (const addr of slice) {
        out.push({
          address: addr,
          balanceMutez: 0,
          balanceTez: 0,
          revealed: false,
          type: "error",
          numTransactions: 0,
        });
      }
    }
    // Small pause between chunks if we ever do >1 chunk; cheap insurance.
    if (i + CHUNK < addresses.length) await sleep(250);
  }
  return out;
}

// Single-account lookup retained for future use (e.g., post-sweep refresh).
export async function fetchAccount(
  address: string,
  baseUrl: string = DEFAULT_BASE_URL,
): Promise<AccountInfo> {
  const [info] = await fetchAccountsBatch([address], baseUrl);
  return info;
}
