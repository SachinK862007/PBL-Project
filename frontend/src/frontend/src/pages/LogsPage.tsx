import { LogDetail } from "@/components/logs/LogDetail";
import { LogRow } from "@/components/logs/LogRow";
import type { RiskLevel } from "@/lib/risk";
import { type ScanRecord, useAppState } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { Link } from "@tanstack/react-router";
import { ArrowUpRight, FileSearch, Search, X } from "lucide-react";
import { useMemo, useState } from "react";

type FilterKey = "all" | RiskLevel;

const FILTERS: { key: FilterKey; label: string }[] = [
  { key: "all", label: "All" },
  { key: "safe", label: "Safe" },
  { key: "suspicious", label: "Suspicious" },
  { key: "high-risk", label: "High Risk" },
];

export default function LogsPage() {
  const { history } = useAppState();
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [selected, setSelected] = useState<ScanRecord | null>(null);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return history.filter((record) => {
      const matchesFilter = filter === "all" || record.level === filter;
      const matchesQuery =
        needle === "" || record.domain.toLowerCase().includes(needle);
      return matchesFilter && matchesQuery;
    });
  }, [history, query, filter]);

  if (selected) {
    return <LogDetail record={selected} onBack={() => setSelected(null)} />;
  }

  const hasHistory = history.length > 0;
  const isFiltering = query.trim() !== "" || filter !== "all";

  return (
    <section data-ocid="logs.page" className="animate-fade-in-up space-y-3">
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <h1 className="font-display text-xl font-semibold text-foreground">
            Logs
          </h1>
          <span className="text-[11px] text-muted-foreground tabular">
            {filtered.length} {filtered.length === 1 ? "scan" : "scans"}
          </span>
        </div>
        <Link
          to="/details"
          data-ocid="logs.full_details_link"
          className="group inline-flex shrink-0 items-center gap-1 rounded-full border border-border bg-card/70 px-2.5 py-1 text-[11px] font-medium text-muted-foreground transition-smooth hover:border-primary/40 hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
        >
          Full details
          <ArrowUpRight
            className="size-3.5 transition-transform duration-200 group-hover:-translate-y-0.5 group-hover:translate-x-0.5"
            aria-hidden="true"
          />
        </Link>
      </header>

      <div className="relative">
        <Search
          className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <input
          type="search"
          data-ocid="logs.search_input"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search by domain"
          aria-label="Search scans by domain"
          className="h-10 w-full rounded-lg border border-input bg-card/70 pl-9 pr-9 text-[13px] text-foreground placeholder:text-muted-foreground transition-smooth focus-visible:border-primary/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
        />
        {query !== "" && (
          <button
            type="button"
            data-ocid="logs.search_clear_button"
            onClick={() => setQuery("")}
            aria-label="Clear search"
            className="absolute right-2 top-1/2 grid size-6 -translate-y-1/2 place-items-center rounded-md text-muted-foreground transition-smooth hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        )}
      </div>

      <fieldset
        data-ocid="logs.filter.tabs"
        className="flex flex-wrap gap-1.5 border-0 p-0"
      >
        <legend className="sr-only">Filter by risk level</legend>
        {FILTERS.map((option) => {
          const active = filter === option.key;
          return (
            <button
              key={option.key}
              type="button"
              data-ocid={`logs.filter.${option.key}.tab`}
              aria-pressed={active}
              onClick={() => setFilter(option.key)}
              className={cn(
                "rounded-full border px-3 py-1 text-[11px] font-medium transition-smooth focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60",
                active
                  ? "border-primary/50 bg-primary/15 text-primary"
                  : "border-border bg-card/60 text-muted-foreground hover:border-border hover:text-foreground",
              )}
            >
              {option.label}
            </button>
          );
        })}
      </fieldset>

      {filtered.length > 0 ? (
        <ul data-ocid="logs.list" className="space-y-2">
          {filtered.map((record, index) => (
            <li key={record.id}>
              <LogRow record={record} index={index} onOpen={setSelected} />
            </li>
          ))}
        </ul>
      ) : (
        <div
          data-ocid="logs.empty_state"
          className="flex flex-col items-center gap-2 rounded-xl border border-dashed border-border bg-card/40 px-4 py-10 text-center"
        >
          <span className="grid size-11 place-items-center rounded-full bg-muted/60">
            <FileSearch
              className="size-5 text-muted-foreground"
              aria-hidden="true"
            />
          </span>
          <p className="font-display text-[13px] font-semibold text-foreground">
            {hasHistory ? "No matching scans" : "No scans yet"}
          </p>
          <p className="max-w-[240px] text-[11px] leading-relaxed text-muted-foreground">
            {hasHistory
              ? "Try a different domain or clear the risk filter."
              : "Scans you run will appear here with their risk level and action taken."}
          </p>
          {isFiltering && (
            <button
              type="button"
              data-ocid="logs.empty_state.reset_button"
              onClick={() => {
                setQuery("");
                setFilter("all");
              }}
              className="mt-1 rounded-full border border-border bg-card px-3 py-1 text-[11px] font-medium text-foreground transition-smooth hover:border-primary/40 hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
            >
              Reset filters
            </button>
          )}
        </div>
      )}
    </section>
  );
}
