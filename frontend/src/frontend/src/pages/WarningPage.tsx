import { Button } from "@/components/ui/button";
import { ContinueAnywayDialog } from "@/components/warning/ContinueAnywayDialog";
import { ReasonList } from "@/components/warning/ReasonList";
import { WarningBanner } from "@/components/warning/WarningBanner";
import { useAppState } from "@/lib/securebrowse-data";
import { useNavigate } from "@tanstack/react-router";
import { ArrowLeft, ShieldCheck } from "lucide-react";
import { useState } from "react";

const FLAGGED_SITE = {
  domain: "secure-bank-login.co",
  score: 18,
  reasons: [
    "Domain registered only 3 days ago.",
    "Login form submits credentials to an unrelated host.",
    "Brand logo copied from a major bank.",
    "SSL certificate issuer does not match the domain.",
  ],
};

export default function WarningPage() {
  const navigate = useNavigate();
  const { addScan } = useAppState();
  const [confirmOpen, setConfirmOpen] = useState(false);

  const goBackToSafety = () => {
    void navigate({ to: "/" });
  };

  const continueAnyway = () => {
    addScan({
      id: `scan-${Date.now()}`,
      domain: FLAGGED_SITE.domain,
      date: new Date().toISOString().slice(0, 10),
      time: new Date().toTimeString().slice(0, 5),
      score: FLAGGED_SITE.score,
      level: "high-risk",
      action: "Bypassed",
      explanation: "You chose to continue to a site flagged as high risk.",
      verified: false,
      signals: [],
      warningSigns: FLAGGED_SITE.reasons,
    });
    setConfirmOpen(false);
    void navigate({ to: "/" });
  };

  return (
    <section
      data-ocid="warning.page"
      className="flex flex-col gap-3.5 animate-fade-in-up"
    >
      <WarningBanner domain={FLAGGED_SITE.domain} score={FLAGGED_SITE.score} />

      <ReasonList reasons={FLAGGED_SITE.reasons} />

      <div className="flex flex-col gap-2">
        <Button
          type="button"
          data-ocid="warning.back_to_safety.primary_button"
          onClick={goBackToSafety}
          className="h-11 w-full rounded-lg bg-gradient-primary text-[13.5px] font-semibold text-primary-foreground shadow-primary-glow transition-smooth hover:brightness-110 active:scale-[0.99]"
        >
          <ShieldCheck className="size-4" strokeWidth={2.4} />
          Go Back to Safety
        </Button>
        <Button
          type="button"
          data-ocid="warning.continue.open_modal_button"
          variant="ghost"
          onClick={() => setConfirmOpen(true)}
          className="h-10 w-full rounded-lg text-[12.5px] font-medium text-muted-foreground transition-smooth hover:bg-muted/50 hover:text-foreground"
        >
          <ArrowLeft className="size-3.5 rotate-180" strokeWidth={2.2} />
          Continue Anyway
        </Button>
      </div>

      <ContinueAnywayDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        domain={FLAGGED_SITE.domain}
        onConfirm={continueAnyway}
      />
    </section>
  );
}
