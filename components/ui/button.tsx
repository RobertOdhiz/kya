import * as React from "react";
import { cn } from "@/lib/cn";

type ButtonVariant = "primary" | "secondary" | "danger" | "ghost";
type ButtonSize = "sm" | "md";

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
}

export function Button({
  className,
  variant = "primary",
  size = "md",
  disabled,
  ...props
}: ButtonProps): React.ReactElement {
  const base =
    "inline-flex items-center justify-center gap-2 rounded-xl font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-offset-0 disabled:opacity-50 disabled:pointer-events-none";

  const sizing =
    size === "sm" ? "h-9 px-3 text-sm" : "h-11 px-4 text-sm sm:text-base";

  const variants: Record<ButtonVariant, string> = {
    primary:
      "bg-[#2D5BFF] text-white hover:bg-[#2D5BFF]/90 focus-visible:ring-[#2D5BFF]/60",
    secondary:
      "bg-white/5 text-zinc-100 border border-white/10 hover:bg-white/8 focus-visible:ring-[#00F0FF]/50",
    danger:
      "bg-[#FF2A2A] text-white hover:bg-[#FF2A2A]/90 focus-visible:ring-[#FF2A2A]/60",
    ghost:
      "bg-transparent text-zinc-100 hover:bg-white/5 focus-visible:ring-white/30",
  };

  return (
    <button
      className={cn(base, sizing, variants[variant], className)}
      disabled={disabled}
      {...props}
    />
  );
}

