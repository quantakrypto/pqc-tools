/**
 * Offline package evidence. Separate from scanner findings and policy gates.
 * A source record about a release never establishes runtime reachability.
 */
import { createHash } from "node:crypto";
import { parseBoundedJson } from "./bounded-json.js";

export interface DependencyCryptoAsset {
  name: string;
  type: "algorithm" | "certificate" | "protocol" | "related-crypto-material";
  posture: string;
  ref?: string;
}

export interface DependencyOccurrence {
  /** Local path in the lockfile, component reference or JSON index. */
  location: string;
  relationship: "direct" | "transitive" | "unknown";
}

export interface DependencyCryptoRecord {
  purl: string;
  occurrences: DependencyOccurrence[];
  /** False for known private or non-registry installs. Never grants consent. */
  lookupEligible: boolean;
  status: "detected" | "unknown";
  reason?: string;
  assets: DependencyCryptoAsset[];
  evidence?:
    | { kind: "local-cbom"; input: number; sha256: string; serialNumber?: string }
    | {
        kind: "opencbom";
        scannedVersion?: string;
        scannedAt?: string;
        analysisCoverage?: string;
        scanner?: string;
      };
}

export interface DependencyInventory {
  source: "package-lock" | "cyclonedx" | "purls";
  packages: DependencyCryptoRecord[];
  unresolved: { location: string; reason: string }[];
}

function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}
function label(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= 1024 && !/\p{Cc}/u.test(v);
}

function exactSemver(version: string): boolean {
  const match =
    /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(
      version,
    );
  // Numeric prerelease identifiers disallow leading zeroes. Build identifiers allow them.
  return !!match && !match[1]?.split(".").some((part) => /^0\d+$/.test(part));
}

/**
 * Deliberately conservative subset. Never strip qualifiers or guess an
 * ecosystem, resolve a version range, or treat a tag as a pinned release.
 */
function exactPurl(v: unknown): v is string {
  if (!label(v)) return false;
  const match = /^pkg:([a-z][a-z0-9.+-]*)\/([^@]+)@([vV]?\d[\w.+-]*)$/.exec(v);
  if (!match) return false;
  const [, type, name, version] = match;
  if (type === "npm") {
    return /^(?:%40[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*$/.test(name) && exactSemver(version);
  }
  return (
    name.split("/").every((s) => /^[a-zA-Z0-9_][a-zA-Z0-9_.+-]*$/.test(s)) &&
    // A plus can introduce release metadata, never a floating selector such as 1.+.
    /^[vV]?\d[\w-]*(?:\.[\w-]+)*(?:\+[\w-]+(?:\.[\w-]+)*)?$/.test(version) &&
    !/(?:^|\.)[xX](?:\.|$)/.test(version)
  );
}

function componentPurl(component: Record<string, unknown>): string | undefined {
  const { purl, version } = component;
  if (
    !exactPurl(purl) ||
    (version !== undefined && version !== purl.slice(purl.lastIndexOf("@") + 1))
  )
    return;
  // CycloneDX can carry a full package name or a separate namespace and leaf.
  // Check each supplied field even when the other field is absent.
  const slash = purl.indexOf("/");
  const type = purl.slice(4, slash);
  const path = purl.slice(slash + 1, purl.lastIndexOf("@")).replace(/^%40/, "@");
  const separator = path.lastIndexOf("/");
  const group = separator < 0 ? "" : path.slice(0, separator);
  if (component.group !== undefined && component.group !== group) return;
  if (component.name !== undefined) {
    if (!label(component.name)) return;
    const normalize = (name: string) => {
      if (type === "pypi") return name.toLowerCase().replace(/[-_.]+/g, "-");
      if (type === "nuget") return name.toLowerCase();
      return name;
    };
    const name = normalize(component.name);
    if (name !== normalize(path) && name !== normalize(path.slice(separator + 1))) return;
  }
  return purl;
}

type Add = (
  purl: unknown,
  location: string,
  relationship: DependencyOccurrence["relationship"],
  eligible: boolean,
) => void;

function npmPackages(
  input: Record<string, unknown>,
  add: Add,
  unresolved: DependencyInventory["unresolved"],
) {
  if ((input.lockfileVersion !== 2 && input.lockfileVersion !== 3) || !record(input.packages))
    throw new Error("expected package-lock.json v2 or v3 with a packages map");
  const root = input.packages[""];
  const direct = new Set<string>();
  if (record(root)) {
    for (const field of [
      "dependencies",
      "devDependencies",
      "optionalDependencies",
      "peerDependencies",
    ]) {
      const deps = root[field];
      if (record(deps)) for (const name of Object.keys(deps)) direct.add("node_modules/" + name);
    }
  }
  for (const [path, node] of Object.entries(input.packages)) {
    if (!path) continue;
    const installed = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path)?.[1];
    if (!installed || !record(node) || node.link === true || !label(node.version)) {
      unresolved.push({ location: path, reason: "workspace, link or missing package version" });
      continue;
    }
    // For an npm alias the path contains the alias and name identifies the release.
    const name = node.name ?? installed;
    const purl = label(name) ? `pkg:npm/${name.replace(/^@/, "%40")}@${node.version}` : undefined;
    const relationship = direct.has(path) ? "direct" : record(root) ? "transitive" : "unknown";
    const registry =
      label(name) &&
      label(node.resolved) &&
      node.resolved ===
        "https://registry.npmjs.org/" +
          name +
          "/-/" +
          name.split("/").at(-1) +
          "-" +
          node.version +
          ".tgz";
    add(purl, path, relationship, registry && node.private !== true);
  }
}

function cyclonedxPackages(input: Record<string, unknown>, add: Add) {
  if (!Array.isArray(input.components)) throw new Error("expected CycloneDX components");
  const subject =
    record(input.metadata) && record(input.metadata.component)
      ? input.metadata.component["bom-ref"]
      : undefined;
  const edges = new Map<string, string[]>();
  if (Array.isArray(input.dependencies)) {
    for (const edge of input.dependencies) {
      if (
        !record(edge) ||
        !label(edge.ref) ||
        !Array.isArray(edge.dependsOn) ||
        !edge.dependsOn.every(label)
      )
        continue;
      if (edges.has(edge.ref)) throw new Error("duplicate CycloneDX dependency ref");
      edges.set(edge.ref, edge.dependsOn);
    }
  }
  const direct = new Set(label(subject) ? edges.get(subject) : undefined);
  // Walk the graph, including cycles, without assuming that every component
  // outside the first level is reachable from the described application.
  const reachable = new Set(direct);
  for (const ref of reachable) for (const next of edges.get(ref) ?? []) reachable.add(next);
  const refs = new Set<string>();
  function visit(items: unknown[], path: string, depth: number) {
    if (depth > 32) throw new Error("CycloneDX component nesting exceeds 32");
    items.forEach((item, i) => {
      if (!record(item)) throw new Error("invalid CycloneDX component");
      const location = `${path}[${i}]`;
      const ref = item["bom-ref"];
      if (label(ref)) {
        if (refs.has(ref) || ref === subject) throw new Error("duplicate CycloneDX component ref");
        refs.add(ref);
      }
      if (item.type !== "cryptographic-asset") {
        const relationship = !label(ref)
          ? "unknown"
          : direct.has(ref)
            ? "direct"
            : reachable.has(ref)
              ? "transitive"
              : "unknown";
        add(componentPurl(item), label(ref) ? ref : location, relationship, item.private !== true);
      }
      if (Array.isArray(item.components))
        visit(item.components, location + ".components", depth + 1);
    });
  }
  visit(input.components, "components", 1);
}

function readAsset(component: unknown): DependencyCryptoAsset {
  if (
    !record(component) ||
    component.type !== "cryptographic-asset" ||
    !label(component.name) ||
    !record(component.cryptoProperties) ||
    (component.components !== undefined &&
      (!Array.isArray(component.components) || component.components.length > 0))
  )
    throw new Error("expected one package CBOM containing only cryptographic assets");
  const type = component.cryptoProperties.assetType;
  if (
    type !== "algorithm" &&
    type !== "certificate" &&
    type !== "protocol" &&
    type !== "related-crypto-material"
  )
    throw new Error("invalid CBOM cryptographic asset type");
  const properties = Array.isArray(component.properties) ? component.properties.filter(record) : [];
  const posture = properties.find((p) => p.name === "quantakrypto:posture")?.value;
  const vulnerable = properties.some(
    (p) => p.name === "quantakrypto:quantumVulnerable" && p.value === "true",
  );
  const reported =
    posture === "quantum-vulnerable" ||
    posture === "quantum-safe" ||
    posture === "not-quantum-relevant" ||
    posture === "post-quantum"
      ? posture
      : "unclassified";
  const ref = component["bom-ref"];
  return {
    name: component.name,
    type,
    posture: vulnerable ? "quantum-vulnerable" : reported,
    ...(label(ref) ? { ref } : {}),
  };
}

function attachCbom(packages: Map<string, DependencyCryptoRecord>, raw: Uint8Array, index: number) {
  const doc = parseBoundedJson(raw, 8_388_608, 64);
  if (
    !record(doc) ||
    doc.bomFormat !== "CycloneDX" ||
    doc.specVersion !== "1.6" ||
    !record(doc.metadata) ||
    !record(doc.metadata.component) ||
    !Array.isArray(doc.components)
  )
    throw new Error("expected a CycloneDX 1.6 CBOM with a metadata.component subject");
  const subject = doc.metadata.component;
  if (
    subject.components !== undefined &&
    (!Array.isArray(subject.components) || subject.components.length)
  ) {
    throw new Error("expected a single package CBOM without nested subject components");
  }
  const purl = componentPurl(subject);
  if (!purl)
    throw new Error("package CBOM must identify one exact versioned metadata.component.purl");
  const target = packages.get(purl);
  if (!target) throw new Error("CBOM subject does not match an exact inventory PURL");
  if (target.evidence) throw new Error("duplicate CBOM for the same PURL");
  const assets = doc.components.map(readAsset);
  const refs = assets.flatMap((asset) => (asset.ref ? [asset.ref] : []));
  if (label(subject["bom-ref"])) refs.push(subject["bom-ref"]);
  if (new Set(refs).size !== refs.length) throw new Error("duplicate CBOM component reference");
  target.lookupEligible = false;
  target.evidence = {
    kind: "local-cbom",
    input: index + 1,
    sha256: createHash("sha256").update(raw).digest("hex"),
    ...(label(doc.serialNumber) ? { serialNumber: doc.serialNumber } : {}),
  };
  target.assets = assets;
  if (assets.length) {
    target.status = "detected";
    delete target.reason;
  } else target.reason = "no-assets-reported";
}

/**
 * Inventory an npm package-lock v2/v3, CycloneDX JSON or array of plain
 * versioned PURLs. Local CBOMs are supplied as bytes to preserve provenance.
 * No files, registries, package managers or network services are consulted.
 */
export function buildDependencyInventory(
  input: unknown,
  cboms: readonly Uint8Array[] = [],
): DependencyInventory {
  const packages = new Map<string, DependencyCryptoRecord>();
  const unresolved: DependencyInventory["unresolved"] = [];
  let source: DependencyInventory["source"];
  const add: Add = (purl, location, relationship, eligible) => {
    if (!exactPurl(purl)) {
      unresolved.push({ location, reason: "missing, inconsistent or unsupported exact PURL" });
      return;
    }
    let entry = packages.get(purl);
    if (!entry) {
      entry = {
        purl,
        occurrences: [],
        lookupEligible: eligible && /^pkg:(?:npm|pypi|maven|golang|cargo|nuget)\//.test(purl),
        status: "unknown",
        reason: "no-record",
        assets: [],
      };
      packages.set(purl, entry);
    }
    entry.occurrences.push({ location, relationship });
    entry.lookupEligible &&= eligible;
  };
  if (Array.isArray(input)) {
    source = "purls";
    input.forEach((purl, i) => add(purl, `purls[${i}]`, "unknown", true));
  } else if (
    record(input) &&
    input.bomFormat === "CycloneDX" &&
    typeof input.specVersion === "string" &&
    /^1\.[0-9]+$/.test(input.specVersion)
  ) {
    source = "cyclonedx";
    cyclonedxPackages(input, add);
  } else if (record(input) && "lockfileVersion" in input) {
    source = "package-lock";
    npmPackages(input, add, unresolved);
  } else throw new Error("expected a package-lock, CycloneDX SBOM or PURL list");
  cboms.forEach((raw, i) => attachCbom(packages, raw, i));
  const sorted = [...packages.values()].sort((a, b) =>
    a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0,
  );
  return { source, packages: sorted, unresolved };
}
