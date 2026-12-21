import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import gsap from "gsap";
import { ShieldCheck } from "lucide-react";

const BOOT_LINES = [
  "INITIALIZING BLACKTRACE KERNEL ................ OK",
  "LOADING NVD + CISA KEV FEEDS ................. MOCK-SAFE",
  "TENANT ISOLATION POLICY: FAIL-CLOSED .......... ENFORCED",
  "SIMULATION LABELING: SIMULATED DATA TAGGED .... READY",
  "COMMAND CENTER UPLINK ......................... ESTABLISHED",
];

const SEEN_KEY = "blacktrace.intro.seen";

function shouldSkip(): boolean {
  if (typeof window === "undefined") return true;
  try {
    if (window.sessionStorage.getItem(SEEN_KEY) === "1") return true;
  } catch {
    // Storage unavailable: still show intro unless reduced motion.
  }
  return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
}

export function CinematicIntro({ onDone }: { onDone: () => void }) {
  const [visible, setVisible] = useState(() => !shouldSkip());
  const [lines, setLines] = useState(0);
  const sweepRef = useRef<HTMLDivElement | null>(null);

  const finish = () => {
    try {
      window.sessionStorage.setItem(SEEN_KEY, "1");
    } catch {
      // Ignore storage errors.
    }
    setVisible(false);
    onDone();
  };

  useEffect(() => {
    if (!visible) {
      onDone();
      return;
    }
    const lineTimer = window.setInterval(() => {
      setLines((count) => {
        if (count >= BOOT_LINES.length) {
          window.clearInterval(lineTimer);
          return count;
        }
        return count + 1;
      });
    }, 320);

    const ctx = gsap.context(() => {
      if (sweepRef.current) {
        gsap.fromTo(
          sweepRef.current,
          { scaleX: 0, transformOrigin: "left center" },
          { scaleX: 1, duration: 1.5, ease: "power3.out" },
        );
      }
    });

    const doneTimer = window.setTimeout(finish, 2500);
    return () => {
      window.clearInterval(lineTimer);
      window.clearTimeout(doneTimer);
      ctx.revert();
    };
  }, [visible]);

  return (
    <AnimatePresence>
      {visible && (
        <motion.div
          className="scanline fixed inset-0 z-[100] flex flex-col items-center justify-center bg-surface-base px-6"
          initial={{ opacity: 1 }}
          exit={{ opacity: 0, filter: "blur(6px)" }}
          transition={{ duration: 0.45 }}
          role="dialog"
          aria-label="BLACKTRACE intro"
        >
          <motion.div
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ duration: 0.5 }}
            className="mb-6 flex size-16 items-center justify-center rounded-2xl border border-accent/50 bg-accent/10 shadow-[0_0_40px_rgba(0,255,156,0.25)]"
          >
            <ShieldCheck className="size-8 text-accent" aria-hidden="true" />
          </motion.div>
          <motion.h1
            initial={{ letterSpacing: "0.1em", opacity: 0 }}
            animate={{ letterSpacing: "0.42em", opacity: 1 }}
            transition={{ duration: 1.1, ease: "easeOut" }}
            className="glow-accent text-center font-mono text-3xl font-bold sm:text-4xl"
          >
            BLACKTRACE
          </motion.h1>
          <div ref={sweepRef} className="mt-4 h-px w-64 bg-accent/80" aria-hidden="true" />

          <div className="mt-8 h-32 w-full max-w-lg font-mono text-[11px] leading-6 text-slate-400" aria-live="polite">
            {BOOT_LINES.slice(0, lines).map((line) => (
              <motion.p key={line} initial={{ opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }}>
                <span className="mr-2 text-accent">&gt;</span>
                {line}
              </motion.p>
            ))}
          </div>

          <button
            type="button"
            onClick={finish}
            className="absolute bottom-8 right-8 rounded border border-border px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500 transition-colors hover:border-accent/50 hover:text-accent"
          >
            Skip intro
          </button>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
