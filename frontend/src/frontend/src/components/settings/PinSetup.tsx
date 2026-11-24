import { Button } from "@/components/ui/button";
import {
  InputOTP,
  InputOTPGroup,
  InputOTPSlot,
} from "@/components/ui/input-otp";
import { cn } from "@/lib/utils";
import { Check, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { useState } from "react";

interface PinSetupProps {
  hasPin: boolean;
  onSave: (pin: string) => void;
  onRemove: () => void;
}

export function PinSetup({ hasPin, onSave, onRemove }: PinSetupProps) {
  const [pin, setPin] = useState("");
  const [error, setError] = useState<string | null>(null);

  const handleSave = () => {
    if (pin.length !== 4) {
      setError("Enter all 4 digits to set your PIN.");
      return;
    }
    setError(null);
    onSave(pin);
    setPin("");
  };

  if (hasPin) {
    return (
      <div
        data-ocid="settings.pin.active_state"
        className="flex items-center gap-3 rounded-xl border border-success/25 bg-success/10 p-3"
      >
        <span className="grid size-8 shrink-0 place-items-center rounded-lg border border-success/30 bg-success/15">
          <ShieldCheck className="size-4 text-success" strokeWidth={2.2} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[13px] font-medium text-foreground">
            PIN protection is set
          </p>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            A 4-digit PIN is required to change protection.
          </p>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          data-ocid="settings.pin.remove_button"
          onClick={onRemove}
          className="h-8 shrink-0 rounded-lg px-2.5 text-[12px] text-muted-foreground hover:text-destructive"
        >
          Remove
        </Button>
      </div>
    );
  }

  return (
    <div
      data-ocid="settings.pin.setup_panel"
      className="rounded-xl border border-border/70 bg-card/60 p-3"
    >
      <div className="flex items-center gap-2">
        <KeyRound className="size-3.5 text-primary" strokeWidth={2.2} />
        <p className="text-[12px] font-medium text-foreground">
          Create a 4-digit PIN
        </p>
      </div>
      <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
        You&apos;ll enter this PIN to turn protection off or change these
        settings.
      </p>
      <div className="mt-3 flex items-center gap-2">
        <InputOTP
          maxLength={4}
          value={pin}
          onChange={(value) => {
            setPin(value.replace(/\D/g, ""));
            if (error) setError(null);
          }}
          inputMode="numeric"
          aria-label="Protection PIN"
          data-ocid="settings.pin.input"
          containerClassName="gap-1.5"
        >
          <InputOTPGroup className="gap-1.5">
            {[0, 1, 2, 3].map((index) => (
              <InputOTPSlot
                key={`pin-slot-${index}`}
                index={index}
                className={cn(
                  "size-9 rounded-lg border border-input bg-background/60 text-sm font-semibold text-foreground",
                  "first:rounded-lg last:rounded-lg",
                )}
              />
            ))}
          </InputOTPGroup>
        </InputOTP>
        <Button
          type="button"
          size="sm"
          data-ocid="settings.pin.save_button"
          onClick={handleSave}
          disabled={pin.length !== 4}
          className="h-9 rounded-lg px-3 text-[12px]"
        >
          <Check className="size-3.5" strokeWidth={2.4} />
          Set PIN
        </Button>
      </div>
      {error ? (
        <p
          data-ocid="settings.pin.error_state"
          className="mt-2 flex items-center gap-1 text-[11px] text-destructive"
        >
          <Lock className="size-3" strokeWidth={2.2} />
          {error}
        </p>
      ) : null}
    </div>
  );
}
