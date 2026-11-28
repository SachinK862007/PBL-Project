import { ClearHistoryDialog } from "@/components/settings/ClearHistoryDialog";
import { PinSetup } from "@/components/settings/PinSetup";
import { SettingRow, SettingsSection } from "@/components/settings/SettingRow";
import { Button } from "@/components/ui/button";
import { useAppState } from "@/lib/securebrowse-data";
import {
  Database,
  Eye,
  History,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useState } from "react";

const HISTORY_CAP = 50;

export default function SettingsPage() {
  const { settings, updateSettings, history, clearHistory } = useAppState();
  const [clearOpen, setClearOpen] = useState(false);
  const [pin, setPin] = useState<string | null>(null);

  const used = history.length;
  const pct = Math.min(100, Math.round((used / HISTORY_CAP) * 100));

  return (
    <section data-ocid="settings.page" className="animate-fade-in-up space-y-5">
      <header className="space-y-1">
        <h1 className="font-display text-xl font-semibold text-foreground">
          Settings
        </h1>
        <p className="text-[12px] leading-relaxed text-muted-foreground">
          Control how SecureBrowse protects you and what stays on this device.
        </p>
      </header>

      <SettingsSection
        ocid="settings.privacy.section"
        icon={Eye}
        title="Privacy"
        description="Decide what SecureBrowse keeps and shares."
      >
        <SettingRow
          ocid="settings.privacy.store_history.switch"
          icon={Database}
          tone="primary"
          title="Local-only history"
          description="Keep scan results on this device only. Nothing leaves your browser."
          checked={settings.storeHistory}
          onCheckedChange={(checked) =>
            updateSettings({ storeHistory: checked })
          }
        />
        <SettingRow
          ocid="settings.privacy.share_stats.switch"
          icon={Radar}
          tone="success"
          title="Anonymous threat sharing"
          description="Share stripped-down threat signals to improve detection for everyone."
          checked={settings.shareAnonymousStats}
          onCheckedChange={(checked) =>
            updateSettings({ shareAnonymousStats: checked })
          }
        />
      </SettingsSection>

      <SettingsSection
        ocid="settings.preferences.section"
        icon={ShieldCheck}
        title="Protection preferences"
        description="Choose how aggressively SecureBrowse steps in."
      >
        <SettingRow
          ocid="settings.preferences.realtime_scan.switch"
          icon={Radar}
          tone="primary"
          title="Real-time scanning"
          description="Check every page as it loads before you interact with it."
          checked={settings.protectionEnabled}
          onCheckedChange={(checked) =>
            updateSettings({ protectionEnabled: checked })
          }
        />
        <SettingRow
          ocid="settings.preferences.warning_pages.switch"
          icon={ShieldAlert}
          tone="warning"
          title="Warning pages"
          description="Show a full-screen warning before opening risky sites."
          checked={settings.warnSuspicious}
          onCheckedChange={(checked) =>
            updateSettings({ warnSuspicious: checked })
          }
        />
      </SettingsSection>

      <SettingsSection
        ocid="settings.history.section"
        icon={History}
        title="Local scan history"
        description="Stored on this device and never uploaded."
      >
        <div className="rounded-xl border border-border/70 bg-card/60 p-3">
          <div className="flex items-baseline justify-between">
            <p className="text-[13px] font-medium text-foreground">
              History size
            </p>
            <p className="tabular text-[12px] text-muted-foreground">
              <span className="font-semibold text-foreground">{used}</span> /{" "}
              {HISTORY_CAP} records
            </p>
          </div>
          <div
            data-ocid="settings.history.size_indicator"
            className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted"
            role="progressbar"
            tabIndex={0}
            aria-valuenow={used}
            aria-valuemin={0}
            aria-valuemax={HISTORY_CAP}
            aria-label="Scan history usage"
          >
            <div
              className="h-full rounded-full bg-gradient-primary transition-[width] duration-500"
              style={{ width: `${pct}%` }}
            />
          </div>
          <Button
            type="button"
            variant="outline"
            data-ocid="settings.history.clear_button"
            onClick={() => setClearOpen(true)}
            disabled={used === 0}
            className="mt-3 h-9 w-full rounded-lg border-destructive/30 bg-transparent text-[13px] text-destructive hover:bg-destructive/10 hover:text-destructive"
          >
            <Trash2 className="size-3.5" strokeWidth={2.2} />
            {used === 0 ? "History is empty" : "Clear history"}
          </Button>
        </div>
      </SettingsSection>

      <SettingsSection
        ocid="settings.lock.section"
        icon={Lock}
        title="Protection lock"
        description="Prevent accidental changes to your protection."
      >
        <SettingRow
          ocid="settings.lock.toggle.switch"
          icon={Lock}
          tone="warning"
          title="Lock protection settings"
          description="Require a PIN before protection can be turned off or changed."
          checked={settings.lockProtection}
          onCheckedChange={(checked) =>
            updateSettings({ lockProtection: checked })
          }
        />
        {settings.lockProtection ? (
          <PinSetup
            hasPin={pin !== null}
            onSave={(value) => setPin(value)}
            onRemove={() => setPin(null)}
          />
        ) : null}
      </SettingsSection>

      <ClearHistoryDialog
        open={clearOpen}
        onOpenChange={setClearOpen}
        count={used}
        onConfirm={clearHistory}
      />
    </section>
  );
}
