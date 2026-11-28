import { Lock, RotateCw, ShieldCheck } from "lucide-react";

/**
 * Simulated browser toolbar that sits above the extension popup so the panel
 * reads as a real popup anchored under the address bar, not a mobile app frame.
 */
export function BrowserChrome() {
  return (
    <div
      data-ocid="chrome.toolbar"
      className="relative select-none border-b border-border/70 bg-surface-sunken/90 px-3 pb-2.5 pt-2.5"
    >
      {/* Window dots + tab strip */}
      <div className="flex items-center gap-2">
        <div className="flex items-center gap-1.5" aria-hidden="true">
          <span className="size-2.5 rounded-full bg-destructive/70" />
          <span className="size-2.5 rounded-full bg-warning/70" />
          <span className="size-2.5 rounded-full bg-success/70" />
        </div>
        <div className="flex min-w-0 flex-1 items-center gap-1.5 rounded-t-md border border-b-0 border-border/60 bg-card/70 px-2.5 py-1">
          <ShieldCheck
            className="size-3 shrink-0 text-primary"
            strokeWidth={2.4}
            aria-hidden="true"
          />
          <span className="truncate text-[10.5px] font-medium text-muted-foreground">
            SecureBrowse — New Tab
          </span>
        </div>
      </div>

      {/* Address bar row */}
      <div className="mt-2 flex items-center gap-2">
        <div
          className="flex items-center gap-1 text-muted-foreground"
          aria-hidden="true"
        >
          <RotateCw className="size-3.5" strokeWidth={2.2} />
        </div>
        <div className="flex min-w-0 flex-1 items-center gap-1.5 rounded-full border border-border/70 bg-background/70 px-2.5 py-1">
          <Lock
            className="size-3 shrink-0 text-success"
            strokeWidth={2.4}
            aria-hidden="true"
          />
          <span className="truncate font-mono text-[10.5px] text-muted-foreground">
            secure-bank-login.co
          </span>
        </div>
        <span
          className="grid size-6 shrink-0 place-items-center rounded-md bg-gradient-primary shadow-primary-glow"
          aria-hidden="true"
        >
          <ShieldCheck
            className="size-3.5 text-primary-foreground"
            strokeWidth={2.4}
          />
        </span>
      </div>

      {/* Popup pointer / notch anchored to the extension icon */}
      <div
        aria-hidden="true"
        className="absolute -bottom-px right-[18px] size-3 translate-y-1/2 rotate-45 border-b border-r border-border bg-card"
      />
    </div>
  );
}
