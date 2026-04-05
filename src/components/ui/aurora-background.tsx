"use client";
import React, { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface AuroraBackgroundProps extends React.HTMLProps<HTMLDivElement> {
  children: ReactNode;
}

export const AuroraBackground = ({
  className,
  children,
  ...props
}: AuroraBackgroundProps) => {
  return (
    <main>
      <div
        className={cn(
          "relative flex flex-col min-h-screen w-full items-center justify-center bg-zinc-950 text-slate-200 overflow-hidden",
          className
        )}
        {...props}
      >
        <div className="absolute inset-0 overflow-hidden">
          <div
            className={cn(
              "filter blur-[10px] pointer-events-none absolute -inset-[10px] opacity-70 will-change-transform",
              "[--aurora:repeating-linear-gradient(100deg,var(--blue-500)_10%,var(--indigo-300)_15%,var(--blue-300)_20%,var(--violet-200)_25%,var(--blue-400)_30%)]",
              "[--dark-gradient:repeating-linear-gradient(100deg,var(--zinc-950)_0%,var(--zinc-950)_7%,var(--transparent)_10%,var(--transparent)_12%,var(--zinc-950)_16%)]",
              "[background-image:var(--dark-gradient),var(--aurora)]",
              "[background-size:300%,_200%] [background-position:50%_50%,50%_50%]",
              "animate-aurora after:content-[''] after:absolute after:inset-0 after:[background-image:var(--dark-gradient),var(--aurora)] after:[background-size:200%,_100%] after:animate-aurora after:mix-blend-difference after:opacity-80"
            )}
          ></div>
        </div>
        <div className="relative z-10 w-full flex items-center justify-center">
            {children}
        </div>
      </div>
    </main>
  );
};
