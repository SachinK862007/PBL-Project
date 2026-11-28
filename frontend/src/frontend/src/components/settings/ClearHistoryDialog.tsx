import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Trash2 } from "lucide-react";

interface ClearHistoryDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  count: number;
  onConfirm: () => void;
}

export function ClearHistoryDialog({
  open,
  onOpenChange,
  count,
  onConfirm,
}: ClearHistoryDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        data-ocid="settings.clear_history.dialog"
        className="max-w-[320px] gap-3 rounded-2xl border-border bg-popover p-5"
      >
        <DialogHeader className="gap-2 text-left">
          <span className="grid size-10 place-items-center rounded-xl border border-destructive/30 bg-destructive/12">
            <Trash2 className="size-5 text-destructive" strokeWidth={2.2} />
          </span>
          <DialogTitle className="font-display text-base font-semibold text-foreground">
            Clear scan history?
          </DialogTitle>
          <DialogDescription className="text-[12px] leading-relaxed text-muted-foreground">
            This permanently removes{" "}
            <span className="font-medium text-foreground">
              {count} {count === 1 ? "record" : "records"}
            </span>{" "}
            from this device. Your protection settings stay unchanged.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter className="mt-1 flex-row gap-2">
          <Button
            type="button"
            variant="outline"
            data-ocid="settings.clear_history.cancel_button"
            onClick={() => onOpenChange(false)}
            className="h-9 flex-1 rounded-lg border-border bg-transparent text-[13px]"
          >
            Cancel
          </Button>
          <Button
            type="button"
            variant="destructive"
            data-ocid="settings.clear_history.confirm_button"
            onClick={() => {
              onConfirm();
              onOpenChange(false);
            }}
            className="h-9 flex-1 rounded-lg text-[13px]"
          >
            Clear history
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
