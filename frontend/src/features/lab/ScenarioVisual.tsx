import { motion } from "framer-motion";

interface VisualProps {
  visual: string;
  color: string;
  accent: string;
}

function Frame({ color, children, label }: { color: string; children: React.ReactNode; label?: string }) {
  return (
    <div
      className="relative flex h-44 w-full items-center justify-center overflow-hidden rounded-lg border bg-black/40"
      style={{ borderColor: `${color}44`, boxShadow: `inset 0 0 40px ${color}12` }}
      aria-hidden="true"
    >
      <div
        className="pointer-events-none absolute inset-0 opacity-30"
        style={{ backgroundImage: `radial-gradient(circle at 50% 40%, ${color}22, transparent 60%)` }}
      />
      {children}
      {label && (
        <span className="absolute bottom-1.5 right-2 font-mono text-[9px] uppercase tracking-[0.18em] text-slate-600">{label}</span>
      )}
    </div>
  );
}

function Bar({ color, height, delay, width = 6 }: { color: string; height: number | string; delay: number; width?: number }) {
  return (
    <motion.div
      className="rounded-sm"
      style={{ width, backgroundColor: color }}
      animate={{ height: [height, typeof height === "number" ? height * 0.45 : height, height] }}
      transition={{ duration: 1.2, repeat: Infinity, delay, ease: "easeInOut" }}
    />
  );
}

export function ScenarioVisual({ visual, color, accent }: VisualProps) {
  const glow = { filter: `drop-shadow(0 0 6px ${color}88)` };

  switch (visual) {
    case "encrypt":
      return (
        <Frame color={color} label="encrypting">
          <div className="grid grid-cols-5 gap-1.5">
            {Array.from({ length: 15 }).map((_, i) => (
              <motion.div
                key={i}
                className="flex size-8 items-center justify-center rounded border font-mono text-[9px]"
                style={{ borderColor: `${color}55`, color }}
                animate={{ backgroundColor: ["#0A0B0D", `${color}22`, "#0A0B0D"], rotateX: [0, 180, 0] }}
                transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.09 }}
              >
                {i % 3 === 0 ? ".locked" : i % 3 === 1 ? "vault" : "pdf"}
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "masquerade":
      return (
        <Frame color={color} label="hidden process">
          <div className="relative h-28 w-48">
            <div className="absolute left-0 top-2 h-14 w-36 rounded-lg border border-slate-600 bg-surface-raised" />
            <div className="absolute bottom-0 right-0 h-20 w-28 rounded-lg border bg-surface-base p-2" style={{ borderColor: `${color}77` }}>
              <div className="font-mono text-[9px] text-slate-400">PDFPro Setup</div>
              <div className="mt-1 h-1 w-full rounded bg-slate-700" />
              <motion.div className="mt-2 size-2 rounded-full" style={{ backgroundColor: color }} animate={{ opacity: [0.2, 1, 0.2] }} transition={{ duration: 1.2, repeat: Infinity }} />
            </div>
            <motion.div
              className="absolute right-2 top-2 rounded border px-2 py-1 font-mono text-[9px]"
              style={{ borderColor: `${color}88`, color, backgroundColor: "#0A0B0D" }}
              animate={{ x: [0, 18, 0, 24, 0], y: [0, 8, 4, 10, 0] }}
              transition={{ duration: 5, repeat: Infinity, repeatType: "reverse" }}
            >
              updater.dll
            </motion.div>
          </div>
        </Frame>
      );
    case "spread":
      return (
        <Frame color={color} label="lateral spread">
          <svg viewBox="0 0 240 130" className="h-full w-full">
            {[
              [120, 65, 40, 25],
              [120, 65, 200, 25],
              [120, 65, 40, 105],
              [120, 65, 200, 105],
              [120, 65, 120, 18],
              [120, 65, 120, 112],
            ].map(([x1, y1, x2, y2], i) => (
              <motion.line
                key={i}
                x1={x1} y1={y1} x2={x2} y2={y2}
                stroke={color}
                strokeWidth={1.4}
                strokeDasharray="4 4"
                animate={{ strokeDashoffset: [0, -16], opacity: [0.2, 0.9, 0.2] }}
                transition={{ duration: 1.4, repeat: Infinity, delay: i * 0.2 }}
              />
            ))}
            {[
              [120, 65, 12],
              [40, 25, 8],
              [200, 25, 8],
              [40, 105, 8],
              [200, 105, 8],
              [120, 18, 7],
              [120, 112, 7],
            ].map(([cx, cy, r], i) => (
              <motion.circle
                key={i}
                cx={cx} cy={cy} r={r}
                fill={i === 0 ? color : "#121417"}
                stroke={color}
                strokeWidth={1.4}
                animate={{ scale: [1, 1.15, 1] }}
                transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.2 }}
                style={{ transformOrigin: `${cx}px ${cy}px` }}
              />
            ))}
          </svg>
        </Frame>
      );
    case "surveillance":
      return (
        <Frame color={color} label="browser data">
          <div className="relative h-28 w-56 overflow-hidden rounded-md border border-slate-700 bg-surface-base">
            <div className="flex gap-1 border-b border-slate-700 px-2 py-1.5">
              {[0, 1, 2].map((i) => <span key={i} className="size-2 rounded-full bg-slate-600" />)}
              <span className="ml-2 truncate font-mono text-[9px] text-slate-500">demo-shop.example/cart</span>
            </div>
            <div className="space-y-1.5 p-2">
              <div className="h-1.5 w-4/5 rounded bg-slate-700" />
              <div className="h-1.5 w-3/5 rounded bg-slate-700" />
              <div className="h-1.5 w-2/3 rounded bg-slate-700" />
            </div>
            <motion.div
              className="absolute inset-x-4 top-9 flex h-10 items-center justify-center rounded border font-mono text-[9px]"
              style={{ borderColor: color, color, backgroundColor: "#0A0B0Ddd" }}
              animate={{ opacity: [0.4, 1, 0.4], scale: [0.98, 1.02, 0.98] }}
              transition={{ duration: 1.8, repeat: Infinity }}
            >
              collecting cookies...
            </motion.div>
          </div>
        </Frame>
      );
    case "keystream":
      return (
        <Frame color={color} label="simulated input">
          <div className="w-56 space-y-1.5 font-mono text-[10px]">
            {["demo.user@example.invalid", "<MASKED-DEMO-PASSWORD>", "card: **** **** **** 4242", "otp: ******"].map((line, i) => (
              <motion.div
                key={line}
                className="flex items-center justify-between rounded border px-2 py-1"
                style={{ borderColor: `${color}33`, color: i === 1 ? color : "#94A3B8" }}
                initial={{ opacity: 0, x: -8 }}
                animate={{ opacity: [0.25, 1, 0.25], x: 0 }}
                transition={{ duration: 2, repeat: Infinity, delay: i * 0.35 }}
              >
                <span className="truncate">{line}</span>
                <span className="ml-2 text-[8px]">key</span>
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "layers":
      return (
        <Frame color={color} label="hidden layer">
          <div className="relative h-28 w-44" style={{ perspective: 600 }}>
            {["user space", "syscalls", "kernel module", "hidden proc"].map((label, i) => (
              <motion.div
                key={label}
                className="absolute left-0 flex h-10 w-full items-center justify-between rounded-md border px-3 font-mono text-[9px]"
                style={{
                  top: i * 22,
                  borderColor: i === 3 ? color : `${accent}44`,
                  color: i === 3 ? color : "#94A3B8",
                  backgroundColor: i === 3 ? "#0A0B0D" : "#121417",
                  transform: `rotateX(54deg) rotateZ(-12deg)`,
                }}
                animate={{ y: [0, i === 3 ? -5 : 0, 0], opacity: i === 3 ? [0.5, 1, 0.5] : 0.8 }}
                transition={{ duration: 2, repeat: Infinity, delay: i * 0.2 }}
              >
                <span>{label}</span>
                {i === 3 && <span className="size-1.5 rounded-full" style={{ backgroundColor: color }} />}
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "remote":
      return (
        <Frame color={color} label="interactive session">
          <div className="flex items-center gap-4">
            <motion.div className="size-20 rounded-md border" style={{ borderColor: color }} animate={{ boxShadow: [`0 0 0px ${color}00`, `0 0 18px ${color}66`, `0 0 0px ${color}00`] }} transition={{ duration: 2, repeat: Infinity }}>
              <div className="flex h-full flex-col items-center justify-center gap-1">
                <div className="h-1 w-10 rounded bg-slate-600" />
                <motion.div className="h-1 w-6 rounded" style={{ backgroundColor: color }} animate={{ x: [-8, 8, -8] }} transition={{ duration: 2.4, repeat: Infinity }} />
              </div>
            </motion.div>
            <div className="w-24 space-y-1 font-mono text-[10px] text-slate-400">
              {["> whoami", "> dir /s", "> upload"].map((cmd, i) => (
                <motion.div key={cmd} animate={{ opacity: [0, 1, 1] }} transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.5 }} style={{ color }}>
                  {cmd}
                </motion.div>
              ))}
            </div>
          </div>
        </Frame>
      );
    case "mesh":
      return (
        <Frame color={color} label="botnet mesh">
          <svg viewBox="0 0 240 132" className="h-full w-full">
            <circle cx="120" cy="66" r="20" fill="#0A0B0D" stroke={color} strokeWidth="1.5" />
            <text x="120" y="69" textAnchor="middle" fontSize="7" fill={color} fontFamily="monospace">C2</text>
            {Array.from({ length: 8 }).map((_, i) => {
              const angle = (i / 8) * Math.PI * 2;
              const x = 120 + Math.cos(angle) * 76;
              const y = 66 + Math.sin(angle) * 48;
              return (
                <g key={i}>
                  <motion.line x1="120" y1="66" x2={x} y2={y} stroke={accent} strokeWidth="0.8" animate={{ opacity: [0.1, 0.8, 0.1] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.2 }} />
                  <motion.circle cx={x} cy={y} r="7" fill="#121417" stroke={i % 3 === 0 ? color : accent} strokeWidth="1" animate={{ r: [6, 8, 6] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.2 }} />
                </g>
              );
            })}
          </svg>
        </Frame>
      );
    case "compute":
      return (
        <Frame color={color} label="cpu hijack">
          <div className="flex flex-col items-center gap-3">
            <div className="flex h-20 items-end gap-1.5">
              {[60, 90, 45, 100, 80, 55, 95, 70].map((h, i) => (
                <Bar key={i} color={i % 2 ? accent : color} height={h} delay={i * 0.1} />
              ))}
            </div>
            <span className="font-mono text-[10px]" style={{ color }}>miner: 380% CPU (simulated)</span>
          </div>
        </Frame>
      );
    case "memory":
      return (
        <Frame color={color} label="in-memory only">
          <div className="grid grid-cols-8 gap-1">
            {Array.from({ length: 32 }).map((_, i) => (
              <motion.span
                key={i}
                className="size-4 rounded-[2px]"
                style={{ backgroundColor: [2, 9, 14, 21, 27].includes(i) ? color : "#1A1D21" }}
                animate={{ opacity: [0.25, 1, 0.25] }}
                transition={{ duration: 1.5, repeat: Infinity, delay: i * 0.05 }}
              />
            ))}
          </div>
        </Frame>
      );
    case "erase":
      return (
        <Frame color={color} label="disk overwrite">
          <div className="grid grid-cols-10 gap-1">
            {Array.from({ length: 40 }).map((_, i) => (
              <motion.span
                key={i}
                className="size-3.5 rounded-[2px]"
                initial={{ backgroundColor: `${accent}66` }}
                animate={{ backgroundColor: ["#334155", "#0A0B0D", "#0A0B0D"] }}
                transition={{ duration: 2.4, repeat: Infinity, delay: i * 0.04 }}
              />
            ))}
          </div>
        </Frame>
      );
    case "transfer":
      return (
        <Frame color={color} label="fake payment">
          <div className="w-52 rounded-md border border-slate-700 bg-surface-base p-3">
            <div className="flex justify-between font-mono text-[9px] text-slate-500">
              <span>beneficiary</span>
              <span style={{ color }}>altered</span>
            </div>
            <div className="mt-2 flex items-center justify-between rounded border px-2 py-1.5" style={{ borderColor: `${color}55` }}>
              <span className="font-mono text-xs text-slate-200">$4,850.00</span>
              <motion.span className="font-mono text-[10px]" style={{ color }} animate={{ opacity: [0.3, 1, 0.3] }} transition={{ duration: 1.2, repeat: Infinity }}>
                pending
              </motion.span>
            </div>
            <motion.div className="mt-2 h-1 rounded" style={{ backgroundColor: color }} animate={{ width: ["10%", "95%", "10%"] }} transition={{ duration: 3, repeat: Infinity }} />
          </div>
        </Frame>
      );
    case "vault":
      return (
        <Frame color={color} label="credential harvest">
          <div className="flex items-center gap-3">
            <motion.div className="flex size-20 items-center justify-center rounded-full border-2" style={{ borderColor: color }} animate={{ rotate: [0, 4, -4, 0] }} transition={{ duration: 4, repeat: Infinity }}>
              <div className="size-4 rounded-full" style={{ backgroundColor: color }} />
            </motion.div>
            <div className="space-y-1.5 font-mono text-[9px] text-slate-400">
              {["Cookies", "Login Data", "Wallet meta", "Sessions"].map((item, i) => (
                <motion.div key={item} className="rounded border px-2 py-1" style={{ borderColor: `${color}44` }} animate={{ opacity: [0.3, 1, 0.3] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.25 }}>
                  {item}
                </motion.div>
              ))}
            </div>
          </div>
        </Frame>
      );
    case "browser":
      return (
        <Frame color={color} label="browser hijack">
          <div className="w-56 overflow-hidden rounded-md border border-slate-700 bg-surface-base">
            <div className="flex items-center gap-2 border-b border-slate-700 px-2 py-1.5">
              <span className="font-mono text-[8px] text-slate-500">search</span>
              <motion.div className="h-3 flex-1 rounded" style={{ backgroundColor: `${color}33` }} animate={{ opacity: [0.4, 1, 0.4] }} transition={{ duration: 1.6, repeat: Infinity }} />
            </div>
            <div className="space-y-1 p-2">
              {[0, 1, 2].map((i) => (
                <motion.div key={i} className="flex items-center gap-2" animate={{ x: [0, 4, 0] }} transition={{ duration: 2, repeat: Infinity, delay: i * 0.2 }}>
                  <span className="size-2 rounded-sm" style={{ backgroundColor: accent }} />
                  <span className="h-1.5 rounded bg-slate-700" style={{ width: `${70 - i * 14}%` }} />
                </motion.div>
              ))}
            </div>
          </div>
        </Frame>
      );
    case "pipeline":
      return (
        <Frame color={color} label="supply chain">
          <div className="flex items-center gap-1 font-mono text-[9px]">
            {["registry", "CI runner", "build", "production"].map((step, i) => (
              <div key={step} className="flex items-center gap-1">
                <motion.div
                  className="rounded border px-2 py-2 text-center"
                  style={{ borderColor: i >= 1 ? color : `${accent}66`, color: i >= 1 ? color : "#94A3B8" }}
                  animate={{ opacity: [0.45, 1, 0.45] }}
                  transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.3 }}
                >
                  {step}
                </motion.div>
                {i < 3 && <span className="text-slate-600">→</span>}
              </div>
            ))}
          </div>
        </Frame>
      );
    case "inbox":
      return (
        <Frame color={color} label="email telemetry">
          <div className="w-56 space-y-1.5">
            {["Payroll Team (URGENT)", "Reply-To: mail-collect", "DMARC: fail", "link: company-hr-portal"].map((row, i) => (
              <motion.div key={row} className="flex items-center gap-2 rounded border px-2 py-1 font-mono text-[9px]" style={{ borderColor: i === 3 ? color : "#23272D" }} animate={{ x: [0, 3, 0] }} transition={{ duration: 2.2, repeat: Infinity, delay: i * 0.2 }}>
                <span className="size-1.5 rounded-full" style={{ backgroundColor: i < 2 ? color : accent }} />
                <span className="text-slate-300">{row}</span>
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "sql":
      return (
        <Frame color={color} label="query telemetry">
          <div className="w-60 space-y-1 rounded border border-slate-700 bg-surface-base p-2 font-mono text-[9px]">
            {["SELECT * FROM users WHERE name =", "'alice' OR '1'='1", "'; DROP TABLE users;--"].map((line, i) => (
              <motion.div key={line} style={{ color: i === 0 ? "#94A3B8" : color }} animate={{ opacity: [0.3, 1, 0.3] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.4 }}>
                {line}
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "authlog":
      return (
        <Frame color={color} label="auth failures">
          <div className="w-60 space-y-1 font-mono text-[7.5px] leading-tight">
            {Array.from({ length: 7 }).map((_, i) => (
              <motion.div key={i} className="flex justify-between rounded bg-black/40 px-1.5 py-0.5" animate={{ opacity: [0.25, 1, 0.25] }} transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.15 }}>
                <span className="text-slate-400">sshd Failed password for root</span>
                <span style={{ color }}>198.51.100.{i + 20}</span>
              </motion.div>
            ))}
          </div>
        </Frame>
      );
    case "traffic":
      return (
        <Frame color={color} label="volumetric flood">
          <div className="flex h-24 items-end gap-1">
            {Array.from({ length: 22 }).map((_, i) => (
              <Bar key={i} color={i % 4 === 0 ? accent : color} height={25 + ((i * 37) % 65)} delay={i * 0.07} width={5} />
            ))}
          </div>
        </Frame>
      );
    case "tls":
      return (
        <Frame color={color} label="certificate warning">
          <div className="w-56 rounded border border-slate-700 bg-surface-base p-3">
            <div className="flex items-center gap-2 font-mono text-[9px]" style={{ color }}>
              <motion.span className="inline-block size-2 rounded-full" style={{ backgroundColor: color }} animate={{ opacity: [0.2, 1, 0.2] }} transition={{ duration: 1.1, repeat: Infinity }} />
              certificate not trusted
            </div>
            <div className="mt-2 space-y-1 font-mono text-[8px] text-slate-500">
              <div>issuer: Lab-Root (unknown CA)</div>
              <div>gateway MAC: aa:bb:cc:99 (duplicate)</div>
              <div>DHCP DNS: 10.30.0.53</div>
            </div>
          </div>
        </Frame>
      );
    case "identity":
      return (
        <Frame color={color} label="identity anomaly">
          <div className="flex items-center gap-5">
            <motion.div className="relative flex size-20 items-center justify-center rounded-full border-2" style={{ borderColor: color }} animate={{ rotate: [0, 360] }} transition={{ duration: 12, repeat: Infinity, ease: "linear" }}>
              <span className="absolute -top-1 size-2 rounded-full" style={{ backgroundColor: color }} />
            </motion.div>
            <div className="space-y-1 font-mono text-[9px] text-slate-400">
              {["02:14 new country", "MFA denied x3", "push approved", "rule: forward"].map((row, i) => (
                <motion.div key={row} animate={{ opacity: [0.3, 1, 0.3] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.3 }} style={{ color: i === 2 ? color : undefined }}>
                  {row}
                </motion.div>
              ))}
            </div>
          </div>
        </Frame>
      );
    case "packets":
      return (
        <Frame color={color} label="pivot path">
          <div className="flex items-center gap-2 font-mono text-[9px]">
            {["internet", "web-01", "db-01"].map((node, i) => (
              <div key={node} className="flex items-center gap-2">
                <motion.div className="rounded border px-3 py-2" style={{ borderColor: color, color: i === 2 ? accent : color }} animate={{ backgroundColor: ["#0A0B0D", `${color}22`, "#0A0B0D"] }} transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.35 }}>
                  {node}
                </motion.div>
                {i < 2 && <span className="text-slate-500">→</span>}
              </div>
            ))}
          </div>
        </Frame>
      );
    case "privilege":
      return (
        <Frame color={color} label="uid escalation">
          <div className="flex flex-col items-center gap-3">
            <div className="font-mono text-[10px] text-slate-400">svc-report</div>
            <div className="h-6 w-px bg-slate-600" />
            <motion.div className="rounded border px-4 py-2 font-mono text-sm" style={{ borderColor: color, color }} animate={{ boxShadow: [`0 0 0 ${color}00`, `0 0 20px ${color}66`, `0 0 0 ${color}00`] }} transition={{ duration: 1.8, repeat: Infinity }}>
              uid=0 (root)
            </motion.div>
          </div>
        </Frame>
      );
    case "egress":
      return (
        <Frame color={color} label="outbound transfer">
          <div className="flex items-center gap-3">
            <div className="rounded border border-slate-700 px-2 py-3 font-mono text-[9px] text-slate-400">WS-77</div>
            <div className="w-28">
              <div className="h-1.5 overflow-hidden rounded bg-slate-800">
                <motion.div className="h-full" style={{ backgroundColor: color }} animate={{ width: ["5%", "100%", "5%"] }} transition={{ duration: 2.6, repeat: Infinity }} />
              </div>
              <div className="mt-1 text-center font-mono text-[8px]" style={{ color }}>1.8 GB → cloud</div>
            </div>
            <div className="rounded border px-2 py-3 font-mono text-[9px]" style={{ borderColor: `${color}66`, color }}>sync</div>
          </div>
        </Frame>
      );
    case "files":
      return (
        <Frame color={color} label="bulk copy">
          <div className="grid grid-cols-6 gap-1.5">
            {Array.from({ length: 18 }).map((_, i) => (
              <motion.div key={i} className="h-5 w-4 rounded-sm border" style={{ borderColor: color }} animate={{ opacity: [0.8, 0.1, 0.8], y: [0, 6, 0] }} transition={{ duration: 1.8, repeat: Infinity, delay: i * 0.08 }} />
            ))}
          </div>
        </Frame>
      );
    case "alert":
      return (
        <Frame color={color} label="zero-day">
          <div className="flex flex-col items-center gap-2">
            <motion.div className="rounded border px-3 py-1 font-mono text-[10px]" style={{ borderColor: color, color }} animate={{ opacity: [0.35, 1, 0.35], scale: [0.98, 1.03, 0.98] }} transition={{ duration: 1.5, repeat: Infinity }}>
              CVSS 9.8 · exploited in wild
            </motion.div>
            <div className="flex gap-1.5">
              {["WAF", "VPN", "isolate", "hunt"].map((tag, i) => (
                <motion.span key={tag} className="rounded border px-1.5 py-0.5 font-mono text-[8px] text-slate-400" animate={{ opacity: [0.4, 1, 0.4] }} transition={{ duration: 1.6, repeat: Infinity, delay: i * 0.25 }}>
                  {tag}
                </motion.span>
              ))}
            </div>
          </div>
        </Frame>
      );
    default:
      return (
        <Frame color={color}>
          <div className="flex items-center gap-2 font-mono text-[10px]" style={{ color, ...glow }}>
            <motion.span className="size-2 rounded-full" style={{ backgroundColor: color }} animate={{ opacity: [0.2, 1, 0.2] }} transition={{ duration: 1.4, repeat: Infinity }} />
            simulation telemetry
          </div>
        </Frame>
      );
  }
}
