import { ProtectionToggle } from "@/components/home/ProtectionToggle";
import { RiskGauge } from "@/components/home/RiskGauge";
import { SignalList } from "@/components/home/SignalList";
import { SiteCard } from "@/components/home/SiteCard";
import { Button } from "@/components/ui/button";
import { Toaster } from "@/components/ui/sonner";
import { riskMeta } from "@/lib/risk";
import { useAppState } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { Link } from "@tanstack/react-router";
import { ArrowRight, ScanLine, ShieldAlert, ShieldOff } from "lucide-react";
import { toast } from "sonner";

export default function HomePage() {
  const { currentSite, protectionEnabled, setProtectionEnabled } =
    useAppState();
  const meta = riskMeta(currentSite.level);

  const handleToggle = (enabled: boolean) => {
    setProtectionEnabled(enabled);
    if (enabled) {
      toast.success("Protection is back on", {
        description: "Every page you open is being scanned again.",
      });
    } else {
      toast.warning("Protection turned off", {
        description: "Sites will load without safety checks.",
      });
    }
  };

  return (
    <section
      data-ocid="home.page"
      className="flex flex-col gap-3 animate-fade-in-up"
    >
      <Toaster position="top-center" richColors closeButton />

      <SiteCard site={currentSite} />

      <ProtectionToggle enabled={protectionEnabled} onChange={handleToggle} />

      <div
        data-ocid="home.score_panel"
        className="relative overflow-hidden rounded-2xl border border-border bg-gradient-panel p-4 shadow-panel"
      >
        <div className="pointer-events-none absolute inset-x-0 -top-16 h-40 bg-[radial-gradient(60%_100%_at_50%_100%,oklch(0.64_0.185_258/0.18),transparent)]" />

        <div className="relative flex flex-col items-center">
          <RiskGauge score={currentSite.score} disabled={!protectionEnabled} />

          {protectionEnabled ? (
            <p
              data-ocid="home.risk_explanation"
              className="mt-3 max-w-[17rem] text-center text-[13px] leading-relaxed text-muted-foreground"
            >
              {currentSite.explanation}
            </p>
          ) : (
            <div
              data-ocid="home.protection_off_state"
              className="mt-3 flex max-w-[17rem] flex-col items-center gap-2 text-center"
            >
              <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/50 px-2.5 py-1 text-[11px] font-medium text-muted-foreground">
                <ShieldOff className="size-3.5" strokeWidth={2.3} />
                Protection paused
              </span>
              <p className="text-[13px] leading-relaxed text-muted-foreground">
                Turn protection back on to score this site and see its signals.
              </p>
              <Button
                type="button"
                size="sm"
                data-ocid="home.re_enable_button"
                onClick={() => handleToggle(true)}
                className="mt-0.5 h-8 rounded-full bg-primary px-4 text-xs font-semibold text-primary-foreground shadow-primary-glow transition-smooth hover:bg-primary/90"
              >
                Re-enable protection
              </Button>
            </div>
          )}
        </div>

        <div className="relative mt-4">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
              Detection signals
            </h2>
            <span
              className={cn(
                "rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider",
                protectionEnabled
                  ? cn(meta.borderClass, meta.bgClass, meta.textClass)
                  : "border-border bg-muted/40 text-muted-foreground",
              )}
            >
              {protectionEnabled ? meta.label : "Paused"}
            </span>
          </div>
          <div
            className={cn(
              !protectionEnabled && "pointer-events-none opacity-45 grayscale",
            )}
          >
            <SignalList signals={currentSite.signals} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2.5">
        <Button
          asChild
          data-ocid="home.full_details_button"
          className="h-11 rounded-xl bg-primary text-[13px] font-semibold text-primary-foreground shadow-primary-glow transition-smooth hover:bg-primary/90"
        >
          <Link to="/details">
            Full Details
            <ArrowRight className="size-4" strokeWidth={2.4} />
          </Link>
        </Button>
        <Button
          asChild
          variant="outline"
          data-ocid="home.scan_url_button"
          className="h-11 rounded-xl border-border bg-secondary/40 text-[13px] font-semibold text-foreground transition-smooth hover:bg-secondary/70"
        >
          <Link to="/scan">
            <ScanLine className="size-4" strokeWidth={2.4} />
            Scan URL
          </Link>
        </Button>
      </div>

      <Link
        to="/warning"
        data-ocid="home.demo_warning_link"
        className="group flex items-center gap-2.5 rounded-xl border border-destructive/25 bg-destructive/[0.06] px-3.5 py-2.5 transition-smooth hover:border-destructive/40 hover:bg-destructive/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-destructive/40"
      >
        <span className="grid size-8 shrink-0 place-items-center rounded-full border border-destructive/25 bg-destructive/12 text-destructive">
          <ShieldAlert className="size-4" strokeWidth={2.3} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[12px] font-semibold text-foreground">
            Preview a high-risk warning
          </p>
          <p className="truncate text-[11px] text-muted-foreground">
            See how a blocked phishing site looks
          </p>
        </div>
        <ArrowRight
          className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-hover:translate-x-0.5 group-hover:text-destructive"
          strokeWidth={2.4}
        />
      </Link>
    </section>
  );
}
