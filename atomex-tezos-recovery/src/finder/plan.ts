// Search plan: which (mnemonic, passphrase) × algorithm × path combinations to
// try, grouped into stages run cheapest-first, and split into work units for
// the worker pool.

import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { ALGOS, type AlgoId } from "./derivations";

export type VarName = "a" | "c" | "i";
export type Ranges = Partial<Record<VarName, [number, number]>>; // [from, to)

// One algorithm over one path template. Template segments are either fixed
// numbers or {a} (account), {c} (chain), {i} (index); a trailing ' hardens.
export interface GridItem {
  algo: AlgoId;
  template: string;
  ranges: Ranges;
}

export interface SeedCandidate {
  mnemonic: string; // normalised: lowercase, single spaces
  passphrase: string;
  label: string; // how this candidate differs from what the user typed
}

export type StageId =
  | "atomex-wide"
  | "atomex-variants"
  | "other-wallets"
  | "passphrases"
  | "mnemonic-typos";

export interface Unit {
  id: number;
  stage: StageId;
  seeds: SeedCandidate[];
  grid: GridItem[];
  leaves: number; // total leaves = seeds.length × Σ grid leaves
}

export interface StageInfo {
  id: StageId;
  title: string;
  detail: string;
}

export const STAGES: StageInfo[] = [
  {
    id: "atomex-wide",
    title: "1. Atomex 2020, wider range",
    detail: "Same algorithm as the main tool, over more accounts and indexes.",
  },
  {
    id: "atomex-variants",
    title: "2. Atomex derivation variants",
    detail: "Byte-order fixes, paper-standard BIP32-Ed25519, all-hardened paths, TrustWallet-style.",
  },
  {
    id: "other-wallets",
    title: "3. Other wallet styles",
    detail: "SLIP-10 (Temple, Kukai, Umami, Ledger paths), account-only paths, bare seed.",
  },
  {
    id: "passphrases",
    title: "4. Passphrase guesses",
    detail: "Your guesses with case/whitespace variations, over a quick grid of the above.",
  },
  {
    id: "mnemonic-typos",
    title: "5. Mnemonic typos",
    detail: "One wrong word, two adjacent words swapped, one missing or extra word.",
  },
];

export interface PlanOptions {
  accounts: number; // accounts 0..accounts-1 for the wide stages
  indexes: number; // address indexes 0..indexes-1 for stage 1
  passphraseGuesses: string[];
}

export const T_ATOMEX = "m/44'/1729'/{a}'/{c}/{i}";
export const T_HARDENED = "m/44'/1729'/{a}'/{c}'/{i}'";
export const T_TEMPLE = "m/44'/1729'/{a}'/0'";
export const T_ACCOUNT = "m/44'/1729'/{a}'";
export const T_MASTER = "m";

interface Segment {
  fixed?: number;
  variable?: VarName;
  hardened: boolean;
}

export function parseTemplate(template: string): Segment[] {
  if (template === "m") return [];
  if (!template.startsWith("m/")) throw new Error(`bad template ${template}`);
  return template
    .slice(2)
    .split("/")
    .map((raw) => {
      const hardened = raw.endsWith("'");
      const body = hardened ? raw.slice(0, -1) : raw;
      const m = /^\{([aci])\}$/.exec(body);
      if (m) return { variable: m[1] as VarName, hardened };
      const n = Number(body);
      if (!Number.isInteger(n) || n < 0) throw new Error(`bad segment ${raw} in ${template}`);
      return { fixed: n, hardened };
    });
}

export function gridLeaves(item: GridItem): number {
  let n = 1;
  for (const s of parseTemplate(item.template)) {
    if (s.variable) {
      const r = item.ranges[s.variable];
      if (!r) throw new Error(`missing range for {${s.variable}} in ${item.template}`);
      n *= Math.max(0, r[1] - r[0]);
    }
  }
  return n;
}

function checkGrid(item: GridItem): GridItem {
  const algo = ALGOS[item.algo];
  const segs = parseTemplate(item.template);
  if (!algo.supportsChildren && segs.length > 0) throw new Error(`${item.algo} cannot derive ${item.template}`);
  if (!algo.supportsSoft && segs.some((s) => !s.hardened)) {
    throw new Error(`${item.algo} cannot derive soft path ${item.template}`);
  }
  return item;
}

// Split a grid item into one item per account (or per index chunk when there
// is no account variable) so the pool can spread it over workers.
function splitByAccount(item: GridItem): GridItem[] {
  const a = item.ranges.a;
  if (!a || a[1] - a[0] <= 1) return [item];
  const out: GridItem[] = [];
  for (let v = a[0]; v < a[1]; v++) out.push({ ...item, ranges: { ...item.ranges, a: [v, v + 1] } });
  return out;
}

// Small grid tried for every passphrase/mnemonic variant. ~130 leaves.
export const QUICK_GRID: GridItem[] = ([
  { algo: "atomex", template: T_ATOMEX, ranges: { a: [0, 2], c: [0, 2], i: [0, 20] } },
  { algo: "atomex-lestore", template: T_ATOMEX, ranges: { a: [0, 1], c: [0, 2], i: [0, 5] } },
  { algo: "bip32ed", template: T_ATOMEX, ranges: { a: [0, 1], c: [0, 2], i: [0, 5] } },
  { algo: "atomex", template: T_HARDENED, ranges: { a: [0, 1], c: [0, 1], i: [0, 5] } },
  { algo: "trustwallet", template: T_ATOMEX, ranges: { a: [0, 1], c: [0, 1], i: [0, 5] } },
  { algo: "slip10", template: T_TEMPLE, ranges: { a: [0, 5] } },
  { algo: "seed32", template: T_MASTER, ranges: {} },
] as GridItem[]).map(checkGrid);

function stageGrid(stage: StageId, o: PlanOptions): GridItem[] {
  const A = Math.max(1, o.accounts);
  const I = Math.max(1, o.indexes);
  const iVar = Math.min(I, 200);
  const iHard = Math.min(I, 100);
  const accountsWide = Math.max(A, 50);
  switch (stage) {
    case "atomex-wide":
      return [{ algo: "atomex", template: T_ATOMEX, ranges: { a: [0, A], c: [0, 2], i: [0, I] } }];
    case "atomex-variants": {
      const items: GridItem[] = [];
      for (const algo of ["atomex-lestore", "bip32ed", "trustwallet"] as AlgoId[]) {
        items.push({ algo, template: T_ATOMEX, ranges: { a: [0, A], c: [0, 2], i: [0, iVar] } });
      }
      for (const algo of ["atomex", "atomex-lestore", "bip32ed", "trustwallet"] as AlgoId[]) {
        items.push({ algo, template: T_HARDENED, ranges: { a: [0, A], c: [0, 2], i: [0, iHard] } });
      }
      return items;
    }
    case "other-wallets": {
      const items: GridItem[] = [
        { algo: "slip10", template: T_TEMPLE, ranges: { a: [0, accountsWide] } },
        { algo: "slip10", template: T_ACCOUNT, ranges: { a: [0, accountsWide] } },
        { algo: "slip10", template: T_HARDENED, ranges: { a: [0, A], c: [0, 2], i: [0, iHard] } },
        { algo: "slip10", template: T_MASTER, ranges: {} },
        { algo: "seed32", template: T_MASTER, ranges: {} },
      ];
      for (const algo of ["atomex", "atomex-lestore", "bip32ed"] as AlgoId[]) {
        items.push({ algo, template: T_TEMPLE, ranges: { a: [0, accountsWide] } });
        items.push({ algo, template: T_ACCOUNT, ranges: { a: [0, accountsWide] } });
        items.push({ algo, template: T_MASTER, ranges: {} });
      }
      return items;
    }
    default:
      return QUICK_GRID;
  }
}

export function normaliseMnemonic(raw: string): string {
  return raw.trim().replace(/\s+/g, " ").toLowerCase();
}

const VALID_LENGTHS = [12, 15, 18, 21, 24];

export function passphraseVariants(guesses: string[], entered: string): SeedCandidate[] {
  const seen = new Set<string>([entered]);
  const out: { passphrase: string; label: string }[] = [];
  const add = (p: string, label: string) => {
    if (seen.has(p)) return;
    seen.add(p);
    out.push({ passphrase: p, label });
  };
  add("", "empty passphrase");
  for (const g of guesses) {
    if (g === "") continue;
    const t = g.trim();
    const cap = t.charAt(0).toUpperCase() + t.slice(1).toLowerCase();
    add(g, `passphrase guess "${g}"`);
    add(t, `passphrase guess "${t}" (trimmed)`);
    add(t.toLowerCase(), `passphrase guess "${t.toLowerCase()}" (lowercase)`);
    add(t.toUpperCase(), `passphrase guess "${t.toUpperCase()}" (uppercase)`);
    add(cap, `passphrase guess "${cap}" (capitalised)`);
    add(g + " ", `passphrase guess "${g} " (trailing space)`);
  }
  return out.map((p) => ({ mnemonic: "", passphrase: p.passphrase, label: p.label }));
}

// Mnemonic variants that still pass the BIP39 checksum.
export function mnemonicVariants(mnemonic: string, passphrase: string): SeedCandidate[] {
  const words = mnemonic.split(" ");
  const out: SeedCandidate[] = [];
  const seen = new Set<string>([mnemonic]);
  const tryAdd = (ws: string[], label: string) => {
    if (!VALID_LENGTHS.includes(ws.length)) return;
    const m = ws.join(" ");
    if (seen.has(m)) return;
    if (!validateMnemonic(m, wordlist)) return;
    seen.add(m);
    out.push({ mnemonic: m, passphrase, label });
  };

  // Adjacent swaps first (cheapest, common transcription error).
  for (let p = 0; p + 1 < words.length; p++) {
    const ws = words.slice();
    [ws[p], ws[p + 1]] = [ws[p + 1], ws[p]];
    tryAdd(ws, `words ${p + 1} and ${p + 2} swapped`);
  }
  // One word replaced.
  if (VALID_LENGTHS.includes(words.length)) {
    for (let p = 0; p < words.length; p++) {
      for (const w of wordlist) {
        if (w === words[p]) continue;
        const ws = words.slice();
        ws[p] = w;
        tryAdd(ws, `word ${p + 1} "${words[p]}" → "${w}"`);
      }
    }
  }
  // One word missing (user wrote down one too few).
  if (VALID_LENGTHS.includes(words.length + 1)) {
    for (let p = 0; p <= words.length; p++) {
      for (const w of wordlist) {
        const ws = words.slice();
        ws.splice(p, 0, w);
        tryAdd(ws, `"${w}" inserted at position ${p + 1}`);
      }
    }
  }
  // One extra word.
  if (VALID_LENGTHS.includes(words.length - 1)) {
    for (let p = 0; p < words.length; p++) {
      const ws = words.slice();
      ws.splice(p, 1);
      tryAdd(ws, `word ${p + 1} "${words[p]}" removed`);
    }
  }
  return out;
}

export function buildStageUnits(
  stage: StageId,
  mnemonic: string,
  passphrase: string,
  o: PlanOptions,
  firstId: number,
): Unit[] {
  const units: Unit[] = [];
  let id = firstId;
  const push = (seeds: SeedCandidate[], grid: GridItem[]) => {
    const per = grid.reduce((s, g) => s + gridLeaves(g), 0);
    units.push({ id: id++, stage, seeds, grid, leaves: per * seeds.length });
  };

  if (stage === "passphrases" || stage === "mnemonic-typos") {
    const seeds =
      stage === "passphrases"
        ? passphraseVariants(o.passphraseGuesses, passphrase).map((s) => ({ ...s, mnemonic }))
        : mnemonicVariants(mnemonic, passphrase);
    const batch = 16;
    for (let s = 0; s < seeds.length; s += batch) push(seeds.slice(s, s + batch), QUICK_GRID);
    return units;
  }

  const seed: SeedCandidate = { mnemonic, passphrase, label: "mnemonic and passphrase as entered" };
  for (const item of stageGrid(stage, o).map(checkGrid)) {
    for (const part of splitByAccount(item)) push([seed], [part]);
  }
  return units;
}
