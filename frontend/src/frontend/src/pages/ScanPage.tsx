import { ScanResultPanel } from "@/components/scan/ScanResultPanel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { riskMeta } from "@/lib/risk";
import {
  type ScanRecord,
  buildScanFromUrl,
  useAppState,
} from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { AlertCircle, Loader2, ScanLine, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";

const PRESETS: { label: string; url: string; level: ScanRecord["level"] }[] = [
  { label: "Safe", url: "https://docs.workspace.io", level: "safe" },
  {
    label: "Suspicious",
    url: "https://free-gift-cards.net",
    level: "suspicious",
  },
  {
    label: "High risk",
    url: "https://secure-bank-login.co",
    level: "high-risk",
  },
];

const URL_PATTERN =
  /^(https?:\/\/)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(:\d{2,5})?(\/[^\s]*)?$/i;

function validate(raw: string): string | null {
  const value = raw.trim();
  if (!value) return "Enter a URL to scan.";
  if (/\s/.test(value)) return "URLs cannot contain spaces.";
  if (!URL_PATTERN.test(value)) {
    return "That doesn't look like a valid URL. Try example.com or https://example.com.";
  }
  return null;
}

export default function ScanPage() {
  const { addScan } = useAppState();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanRecord | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  function runScan(raw: string) {
    const trimmed = raw.trim();
    const validationError = validate(trimmed);
    if (validationError) {
      setError(validationError);
      return;
    }
    setError(null);
    setScanning(true);
    setResult(null);
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => {
      const record = buildScanFromUrl(trimmed);
      setResult(record);
      addScan(record);
      setScanning(false);
    }, 1100);
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    runScan(url);
  }

  function handlePreset(preset: (typeof PRESETS)[number]) {
    setUrl(preset.url);
    runScan(preset.url);
  }

  return (
    <section data-ocid="scan.page" className="animate-fade-in-up space-y-4">
      <div>
        <h1 className="font-display text-xl font-semibold text-foreground">
          Scan URL
        </h1>
        <p className="mt-0.5 text-xs text-muted-foreground">
          Check any link for phishing signals before you open it.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        noValidate
        className="rounded-2xl border border-border bg-card p-3 shadow-subtle"
      >
        <label
          htmlFor="scan-url"
          className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-muted-foreground"
        >
          Website address
        </label>
        <div className="flex items-center gap-2">
          <div className="relative min-w-0 flex-1">
            <ShieldCheck className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              id="scan-url"
              data-ocid="scan.url_input"
              type="text"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="example.com"
              value={url}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? "scan-url-error" : undefined}
              onChange={(e) => {
                setUrl(e.target.value);
                if (error) setError(null);
              }}
              className="h-10 rounded-lg pl-9 text-sm"
            />
          </div>
          <Button
            type="submit"
            data-ocid="scan.scan_button"
            disabled={scanning}
            className="h-10 shrink-0 rounded-lg px-4 font-semibold shadow-primary-glow"
          >
            {scanning ? (
              <Loader2 className="size-4 animate-spin" />
            ) : (
              <ScanLine className="size-4" />
            )}
            {scanning ? "Scanning" : "Scan"}
          </Button>
        </div>

        {error && (
          <p
            id="scan-url-error"
            data-ocid="scan.error_state"
            className="mt-2 flex items-center gap-1.5 text-xs text-destructive"
          >
            <AlertCircle className="size-3.5 shrink-0" />
            {error}
          </p>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-muted-foreground">Try:</span>
          {PRESETS.map((preset) => {
            const meta = riskMeta(preset.level);
            return (
              <button
                key={preset.url}
                type="button"
                data-ocid={`scan.preset.${preset.level}`}
                onClick={() => handlePreset(preset)}
                disabled={scanning}
                className={cn(
                  "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-smooth hover:brightness-110 disabled:opacity-50",
                  meta.borderClass,
                  meta.bgClass,
                  meta.textClass,
                )}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
      </form>

      {scanning && (
        <div
          data-ocid="scan.loading_state"
          className="flex flex-col items-center gap-3 rounded-2xl border border-border bg-card p-8 shadow-subtle"
        >
          <span className="relative grid size-14 place-items-center">
            <span className="absolute inset-0 animate-pulse-ring rounded-full bg-primary/30" />
            <span className="grid size-14 place-items-center rounded-full bg-primary/12">
              <Loader2 className="size-6 animate-spin text-primary" />
            </span>
          </span>
          <p className="text-sm font-medium text-foreground">
            Analyzing signals…
          </p>
          <p className="text-xs text-muted-foreground">
            Checking certificate, reputation and page behavior
          </p>
        </div>
      )}

      {!scanning && result && <ScanResultPanel record={result} />}

      {!scanning && !result && (
        <div
          data-ocid="scan.empty_state"
          className="flex flex-col items-center gap-2 rounded-2xl border border-dashed border-border bg-card/40 px-6 py-10 text-center"
        >
          <span className="grid size-12 place-items-center rounded-full bg-muted/50">
            <ScanLine className="size-5 text-muted-foreground" />
          </span>
          <p className="text-sm font-medium text-foreground">No scan yet</p>
          <p className="max-w-[240px] text-xs text-muted-foreground">
            Paste a link above or pick a sample to see how SecureBrowse rates a
            site.
          </p>
        </div>
      )}
    </section>
  );
}
