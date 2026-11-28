import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { AlertTriangle } from "lucide-react";
import { useEffect, useState } from "react";

interface ContinueAnywayDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  domain: string;
  onConfirm: () => void;
}

export function ContinueAnywayDialog({
  open,
  onOpenChange,
  domain,
  onConfirm,
}: ContinueAnywayDialogProps) {
  const [acknowledged, setAcknowledged] = useState(false);

  useEffect(() => {
    if (!open) setAcknowledged(false);
  }, [open]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        data-ocid="warning.continue.dialog"
        className="max-w-[340px] gap-4 rounded-2xl border-border bg-popover p-5 shadow-elevated"
      >
        <DialogHeader className="gap-2 text-left">
          <span className="grid size-10 place-items-center rounded-xl bg-destructive/12 text-destructive">
            <AlertTriangle className="size-5" strokeWidth={2.3} />
          </span>
          <DialogTitle className="font-display text-base font-semibold tracking-tight text-foreground">
            Continue at your own risk?
          </DialogTitle>
          <DialogDescription className="text-[12.5px] leading-relaxed text-muted-foreground">
            SecureBrowse strongly advises against visiting{" "}
            <span className="break-all font-mono text-[12px] text-foreground">
              {domain}
            </span>
            . It may steal your passwords or personal information.
          </DialogDescription>
        </DialogHeader>

        <div className="flex items-start gap-2.5 rounded-xl border border-border bg-muted/40 px-3 py-2.5">
          <Checkbox
            id="warning-acknowledge"
            data-ocid="warning.continue.checkbox"
            checked={acknowledged}
            onCheckedChange={(value) => setAcknowledged(value === true)}
            className="mt-0.5"
          />
          <Label
            htmlFor="warning-acknowledge"
            className="cursor-pointer text-[12px] font-normal leading-relaxed text-foreground/90"
          >
            I understand the risk and want to proceed anyway.
          </Label>
        </div>

        <DialogFooter className="flex-col-reverse gap-2 sm:flex-col-reverse">
          <Button
            type="button"
            data-ocid="warning.continue.cancel_button"
            variant="outline"
            onClick={() => onOpenChange(false)}
            className="h-10 w-full rounded-lg border-input bg-transparent text-[13px] font-medium text-foreground hover:bg-muted/60"
          >
            Go Back to Safety
          </Button>
          <Button
            type="button"
            data-ocid="warning.continue.confirm_button"
            variant="destructive"
            disabled={!acknowledged}
            onClick={onConfirm}
            className="h-10 w-full rounded-lg text-[13px] font-semibold"
          >
            Continue Anyway
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
