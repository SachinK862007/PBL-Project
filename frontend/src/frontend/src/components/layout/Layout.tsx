import { BrowserChrome } from "@/components/layout/BrowserChrome";
import { useAppState } from "@/lib/securebrowse-data";
import { cn } from "@/lib/utils";
import { Link, useRouterState } from "@tanstack/react-router";
import { FileText, Home, ScanLine, Settings, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";

const TABS = [
  { to: "/", label: "Home", icon: Home },
  { to: "/scan", label: "Scan", icon: ScanLine },
  { to: "/logs", label: "Logs", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
] as const;

function ProtectionPill() {
  const { protectionEnabled } = useAppState();
  return (
    <span
      data-ocid="header.protection_status"
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-smooth",
        protectionEnabled
          ? "border-success/30 bg-success/12 text-success"
          : "border-border bg-muted/40 text-muted-foreground",
      )}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          protectionEnabled ? "bg-success" : "bg-muted-foreground",
        )}
      />
      {protectionEnabled ? "Protection ON" : "Protection OFF"}
    </span>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const year = new Date().getFullYear();

  return (
    <div className="flex min-h-dvh w-full justify-center bg-background px-0 py-0 sm:px-6 sm:py-8">
      {/* Popup shell: simulated browser toolbar + fixed-height extension panel */}
      <div className="flex w-full max-w-[400px] flex-col sm:my-auto">
        <div className="overflow-hidden border-border bg-card shadow-elevated sm:rounded-2xl sm:border">
          <BrowserChrome />

          <div className="flex h-[calc(100dvh-104px)] max-h-[640px] min-h-[520px] flex-col bg-background">
            <header className="z-20 shrink-0 border-b border-border bg-card/95 backdrop-blur supports-[backdrop-filter]:bg-card/80">
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <Link
                  to="/"
                  data-ocid="header.logo_link"
                  className="flex min-w-0 items-center gap-2.5 rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
                >
                  <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-gradient-primary shadow-primary-glow">
                    <ShieldCheck
                      className="size-[18px] text-primary-foreground"
                      strokeWidth={2.4}
                    />
                  </span>
                  <span className="truncate font-display text-[15px] font-semibold tracking-tight text-foreground">
                    SecureBrowse
                  </span>
                </Link>
                <ProtectionPill />
              </div>
            </header>

            <main className="min-h-0 flex-1 overflow-y-auto bg-ambient px-4 pb-4 pt-4">
              {children}
            </main>

            <footer className="shrink-0 border-t border-border bg-card/60 px-4 py-2 text-center">
              <a
                href={`https://caffeine.ai?utm_source=caffeine-footer&utm_medium=referral&utm_content=${encodeURIComponent(
                  typeof window !== "undefined" ? window.location.hostname : "",
                )}`}
                target="_blank"
                rel="noreferrer"
                className="text-[10px] text-muted-foreground transition-smooth hover:text-foreground"
              >
                © {year}. Built with love using caffeine.ai
              </a>
            </footer>

            <nav
              aria-label="Primary"
              data-ocid="nav.tab_bar"
              className="z-20 grid shrink-0 grid-cols-4 border-t border-border bg-card/95 backdrop-blur supports-[backdrop-filter]:bg-card/85"
            >
              {TABS.map((tab) => {
                const active =
                  tab.to === "/"
                    ? pathname === "/"
                    : pathname.startsWith(tab.to);
                const Icon = tab.icon;
                return (
                  <Link
                    key={tab.to}
                    to={tab.to}
                    data-ocid={`nav.${tab.label.toLowerCase()}.tab`}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "group relative flex flex-col items-center gap-1 py-2.5 text-[10px] font-medium transition-smooth outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/60",
                      active
                        ? "text-primary"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <span
                      className={cn(
                        "absolute inset-x-3 top-0 h-0.5 rounded-full transition-smooth",
                        active ? "bg-primary" : "bg-transparent",
                      )}
                    />
                    <Icon
                      className={cn(
                        "size-[18px] transition-transform duration-200 group-active:scale-90",
                        active &&
                          "drop-shadow-[0_0_8px_oklch(0.64_0.185_258/0.55)]",
                      )}
                      strokeWidth={active ? 2.4 : 2}
                    />
                    {tab.label}
                  </Link>
                );
              })}
            </nav>
          </div>
        </div>
      </div>
    </div>
  );
}
