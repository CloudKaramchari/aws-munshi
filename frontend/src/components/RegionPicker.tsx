import { Tabs } from "./ui";

/** Commercial AWS regions. Regions an account has not enabled are skipped by the scanner anyway. */
export const AWS_REGIONS: [string, string][] = [
  ["us-east-1", "N. Virginia"], ["us-east-2", "Ohio"], ["us-west-1", "N. California"], ["us-west-2", "Oregon"],
  ["ca-central-1", "Canada Central"], ["ca-west-1", "Calgary"], ["mx-central-1", "Mexico"], ["sa-east-1", "São Paulo"],
  ["eu-west-1", "Ireland"], ["eu-west-2", "London"], ["eu-west-3", "Paris"], ["eu-central-1", "Frankfurt"],
  ["eu-central-2", "Zurich"], ["eu-north-1", "Stockholm"], ["eu-south-1", "Milan"], ["eu-south-2", "Spain"],
  ["ap-south-1", "Mumbai"], ["ap-south-2", "Hyderabad"], ["ap-southeast-1", "Singapore"], ["ap-southeast-2", "Sydney"],
  ["ap-southeast-3", "Jakarta"], ["ap-southeast-4", "Melbourne"], ["ap-southeast-5", "Malaysia"], ["ap-southeast-7", "Thailand"],
  ["ap-northeast-1", "Tokyo"], ["ap-northeast-2", "Seoul"], ["ap-northeast-3", "Osaka"], ["ap-east-1", "Hong Kong"],
  ["ap-east-2", "Taipei"], ["me-south-1", "Bahrain"], ["me-central-1", "UAE"], ["il-central-1", "Tel Aviv"],
  ["af-south-1", "Cape Town"],
];

export interface RegionValue { regions: string[]; excluded_regions: string[] }
type Mode = "all" | "only";

export const modeOf = (v: RegionValue): Mode => (v.regions.length ? "only" : "all");

/** One-line description for tables. */
export function describeRegions(v: RegionValue): string {
  if (v.regions.length) {
    const kept = v.regions.filter((r) => !v.excluded_regions.includes(r));
    return `Only ${kept.join(", ")}`;
  }
  return v.excluded_regions.length ? `All enabled except ${v.excluded_regions.join(", ")}` : "All enabled regions";
}

export default function RegionPicker({ value, onChange }: { value: RegionValue; onChange: (v: RegionValue) => void }) {
  const mode = modeOf(value);
  // "only" mode: the chip list is the allow-list. "all" mode: the chip list is the opt-out list.
  const picked = mode === "only" ? value.regions : value.excluded_regions;
  const toggle = (r: string) => {
    const next = picked.includes(r) ? picked.filter((x) => x !== r) : [...picked, r];
    if (mode === "only" && !next.length) return; // keep at least one region; switch mode to scan everything
    onChange(mode === "only" ? { regions: next, excluded_regions: [] } : { regions: [], excluded_regions: next });
  };
  const setMode = (m: Mode) => {
    if (m === mode) return;
    // Switching keeps the intent: "only us-east-1" <-> "all except" starts empty; never leave both lists set.
    onChange(m === "only" ? { regions: ["us-east-1"], excluded_regions: [] } : { regions: [], excluded_regions: [] });
  };

  return (
    <div className="region-picker">
      <Tabs value={mode} onChange={setMode}
        options={[{ value: "all", label: "All regions, opt out some" }, { value: "only", label: "Only selected regions" }]} />
      <p className="small muted" style={{ margin: "8px 0" }}>
        {mode === "all"
          ? "Every region enabled in each account is scanned. Click a region to opt it out (it is never scanned)."
          : "Only the highlighted regions are scanned. Click to add or remove."}
        {" "}IAM, S3 and other account-wide services are always scanned.
      </p>
      <div className="chips">
        {AWS_REGIONS.map(([code, name]) => {
          const on = picked.includes(code);
          const cls = mode === "all" ? (on ? "chip off" : "chip") : on ? "chip on" : "chip";
          return (
            <button key={code} type="button" className={cls} onClick={() => toggle(code)} title={`${name}${mode === "all" && on ? " · opted out" : ""}`}
              aria-pressed={on}>
              {code}
            </button>
          );
        })}
      </div>
      {mode === "all" && value.excluded_regions.length > 0 && (
        <p className="small" style={{ margin: "8px 0 0" }}>Opted out: <b>{value.excluded_regions.length}</b> region{value.excluded_regions.length > 1 ? "s" : ""}.
          {" "}<button type="button" className="linklike" onClick={() => onChange({ regions: [], excluded_regions: [] })}>Clear</button></p>
      )}
    </div>
  );
}
