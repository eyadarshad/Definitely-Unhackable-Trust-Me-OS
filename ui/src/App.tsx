import { useEffect, useRef, useState } from 'react'
import { motion, useScroll, useSpring, useTransform } from 'motion/react'
import { Shield, Lock, Activity, HardDrive, ArrowDown, CheckCircle2, Sparkles } from 'lucide-react'
import { SAMPLE_OSCAP_RULES, SAMPLE_TELEMETRY, type OscapRule, type TelemetryEvent } from './data/hspData'
import { LiquidGlassCard } from './components/ui/LiquidGlassCard'
import { NumberTicker, ScrollParallaxColumn } from './components/ui/MotionPrimitives'
import { AnimatedBeamTopology } from './components/AnimatedBeamTopology'
import { OpenScapExplorer } from './components/OpenScapExplorer'
import { RolesAndBootcPanel } from './components/RolesAndBootcPanel'

interface LiveStatus {
  hostname?: string
  role?: string
  selinux?: string
  oscap_score?: number | null
  stock_oscap_score?: number | null
  oscap_scanned?: boolean
  oscap_rules?: OscapRule[] | null
  telemetry?: TelemetryEvent[] | null
  live?: boolean
}

export function App() {
  const heroRef = useRef<HTMLDivElement>(null)
  const { scrollYProgress } = useScroll()
  const smoothProgress = useSpring(scrollYProgress, { stiffness: 220, damping: 32, restDelta: 0.001 })

  // Continuous scroll-driven Apple-style hero perspective & parallax compression
  const { scrollYProgress: heroScroll } = useScroll({
    target: heroRef,
    offset: ['start start', 'end start']
  })
  const heroScale = useTransform(heroScroll, [0, 1], [1, 0.92])
  const heroOpacity = useTransform(heroScroll, [0, 0.85], [1, 0.25])
  const heroY = useTransform(heroScroll, [0, 1], [0, 64])

  const [status, setStatus] = useState<LiveStatus>({
    hostname: 'hsp-mgmt',
    role: 'mgmt',
    selinux: 'Enforcing',
    oscap_score: 94,
    telemetry: SAMPLE_TELEMETRY,
    live: false
  })

  useEffect(() => {
    fetch('/api/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && data.hostname) {
          setStatus({ ...data, live: true })
        }
      })
      .catch(() => {})
  }, [])

  return (
    <div className="min-h-screen bg-[#05080F] text-[#F5F7FA]">
      {/* Scroll-Driven Top Progress Hairline */}
      <motion.div
        className="fixed top-0 left-0 right-0 z-50 h-[2px] origin-left bg-gradient-to-r from-[#0A84FF] via-[#5E5CE6] to-[#30D158]"
        style={{ scaleX: smoothProgress }}
      />

      {/* Apple Dynamic-Island Style Floating Glass Navigation */}
      <header className="fixed top-4 left-0 right-0 z-40 flex justify-center px-4">
        <motion.nav
          initial={{ y: -24, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ type: 'spring', stiffness: 280, damping: 24 }}
          className="liquid-pill flex items-center gap-3 rounded-full px-4 py-2 sm:gap-6 sm:px-6"
        >
          <a href="#top" className="flex items-center gap-2 text-sm font-semibold tracking-tight text-white">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#0A84FF]/20 text-[#0A84FF]">
              <Shield className="h-3.5 w-3.5" />
            </span>
            HSP <span className="hidden text-xs font-normal text-white/45 sm:inline">Rocky Linux 9</span>
          </a>

          <div className="hidden items-center gap-5 text-xs font-medium text-white/70 md:flex">
            <a href="#bento" className="hover:text-white transition-colors">Posture</a>
            <a href="#topology" className="hover:text-white transition-colors">Topology</a>
            <a href="#openscap" className="hover:text-white transition-colors">OpenSCAP</a>
            <a href="#delivery" className="hover:text-white transition-colors">Packer & bootc</a>
          </div>

          <span className="inline-flex items-center gap-1.5 rounded-full bg-[#30D158]/15 px-2.5 py-1 text-[11px] font-semibold text-[#30D158]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#30D158] animate-pulse" />
            {status.live
              ? `Live (${status.hostname} · SELinux ${status.selinux ?? 'Unverified'})`
              : 'Reference Preview (Offline)'}
          </span>
        </motion.nav>
      </header>

      {/* Hero Section with Scroll-Driven Scale + Parallax */}
      <section id="top" ref={heroRef} className="relative flex min-h-[92vh] items-center justify-center px-4 pt-24 pb-12">
        <motion.div
          style={{ scale: heroScale, opacity: heroOpacity, y: heroY }}
          className="mx-auto max-w-5xl text-center"
        >
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
            className="inline-flex items-center gap-2 rounded-full border border-white/12 bg-white/[0.05] px-4 py-1.5 text-xs font-medium text-[#64D2FF] backdrop-blur-xl"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Measured Hardening · Rocky Linux 9 · SELinux Enforcing · Zero Lock-In
          </motion.div>

          <motion.h1
            initial={{ opacity: 0, y: 22 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.75, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
            className="mt-6 bg-gradient-to-b from-white via-white to-white/60 bg-clip-text text-4xl font-semibold tracking-[-0.03em] text-transparent sm:text-6xl md:text-7xl"
          >
            Hardened Server Platform.
            <br />
            Proven by Evidence.
          </motion.h1>

          <motion.p
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.75, delay: 0.16, ease: [0.22, 1, 0.36, 1] }}
            className="mx-auto mt-6 max-w-2xl text-base leading-relaxed text-white/65 sm:text-lg"
          >
            Role-isolated Rocky Linux 9 infrastructure with SELinux enforcing, TPM2-backed LUKS2 encryption,
            Wazuh &amp; mTLS telemetry, and auditor-ready OpenSCAP Before/After compliance bundles.
          </motion.p>

          {/* Hero Floating Glass Metric Strip */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.24, ease: [0.22, 1, 0.36, 1] }}
            className="mx-auto mt-10 grid max-w-3xl grid-cols-2 gap-3.5 sm:grid-cols-4"
          >
            {[
              {
                label: status.live && status.oscap_score == null ? 'OpenSCAP (Pending Scan)' : 'OpenSCAP Baseline',
                val: status.oscap_score ?? (status.live ? 0 : 94),
                suffix: '%'
              },
              { label: 'Isolated Trust Roles', val: 7, suffix: '' },
              { label: 'Deploy-to-Evidence', val: 30, suffix: 'm' },
              { label: 'Upstream OS License', val: 0, suffix: '$' }
            ].map((m) => (
              <LiquidGlassCard key={m.label} className="p-4 text-center">
                <div className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  <NumberTicker value={m.val} suffix={m.suffix} />
                </div>
                <div className="mt-1 text-[11px] font-medium text-white/50">{m.label}</div>
              </LiquidGlassCard>
            ))}
          </motion.div>

          <motion.a
            href="#bento"
            animate={{ y: [0, 6, 0] }}
            transition={{ repeat: Infinity, duration: 2.2, ease: 'easeInOut' }}
            className="mt-12 inline-flex items-center gap-1.5 text-xs font-medium text-white/45 hover:text-white/80"
          >
            Scroll to explore architecture <ArrowDown className="h-3.5 w-3.5" />
          </motion.a>
        </motion.div>
      </section>

      {/* Main Content Container */}
      <main className="mx-auto max-w-6xl space-y-12 px-4 pb-28">
        {/* Scroll-Parallax Bento Grid */}
        <section id="bento" className="grid grid-cols-1 gap-5 md:grid-cols-3">
          <ScrollParallaxColumn offset={22}>
            <LiquidGlassCard className="h-full p-6" spotlightColor="rgba(48, 209, 88, 0.16)">
              <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#30D158]/15 text-[#30D158]">
                <Lock className="h-5 w-5" />
              </div>
              <h3 className="mt-4 text-lg font-semibold text-white">SELinux + LUKS2 TPM2</h3>
              <p className="mt-2 text-sm leading-relaxed text-white/65">
                Runtime &amp; persistent SELinux targeted enforcing with minimal reviewed <code className="font-mono text-xs">.te</code> modules
                and TPM2 PCR7 disk unlock paired with off-host escrowed recovery keys.
              </p>
            </LiquidGlassCard>
          </ScrollParallaxColumn>

          <ScrollParallaxColumn offset={8}>
            <LiquidGlassCard className="h-full p-6" spotlightColor="rgba(10, 132, 255, 0.18)">
              <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#0A84FF]/15 text-[#0A84FF]">
                <Activity className="h-5 w-5" />
              </div>
              <h3 className="mt-4 text-lg font-semibold text-white">Wazuh FIM + mTLS rsyslog</h3>
              <p className="mt-2 text-sm leading-relaxed text-white/65">
                Real-time File Integrity Monitoring, daily AIDE checks, logged <code className="font-mono text-xs">sudo</code> I/O, and{' '}
                <code className="font-mono text-xs">x509/name</code> mutual-TLS log forwarding to <code className="font-mono text-xs">hsp-mgmt</code>.
              </p>
            </LiquidGlassCard>
          </ScrollParallaxColumn>

          <ScrollParallaxColumn offset={28}>
            <LiquidGlassCard className="h-full p-6" spotlightColor="rgba(255, 159, 10, 0.16)">
              <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#FF9F0A]/15 text-[#FF9F0A]">
                <HardDrive className="h-5 w-5" />
              </div>
              <h3 className="mt-4 text-lg font-semibold text-white">Restic &amp; Clean-VM Restore</h3>
              <p className="mt-2 text-sm leading-relaxed text-white/65">
                Deduplicated off-site encrypted Restic backups enforcing external key custody—never bundled inside archives—proven by clean-VM restore drills.
              </p>
            </LiquidGlassCard>
          </ScrollParallaxColumn>
        </section>

        {/* Interactive 6-Role Animated Beam Topology */}
        <section id="topology">
          <AnimatedBeamTopology />
        </section>

        {/* Interactive OpenSCAP Before/After Evidence Explorer */}
        <section id="openscap">
          <OpenScapExplorer
            rules={status.oscap_rules && status.oscap_rules.length > 0 ? status.oscap_rules : SAMPLE_OSCAP_RULES}
            stockScore={status.stock_oscap_score ?? 41}
            hspScore={status.oscap_score ?? (status.live ? 0 : 94)}
          />
        </section>

        {/* Packer v1.0 & Atomic bootc v2.0 */}
        <section id="delivery">
          <RolesAndBootcPanel />
        </section>

        {/* Live Off-Host Telemetry Feed */}
        <section>
          <LiquidGlassCard className="p-6 md:p-8" spotlightColor="rgba(191, 90, 242, 0.15)" hoverLift={false}>
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-xl font-semibold text-white">Off-Host Telemetry &amp; Audit Stream</h3>
                <p className="mt-1 text-xs text-white/55">
                  Read-only feed aggregated on <code className="font-mono">hsp-mgmt</code> (zero write capability from UI)
                </p>
              </div>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-3 py-1 text-[11px] font-medium text-white/75">
                <CheckCircle2 className="h-3.5 w-3.5 text-[#30D158]" /> Read-Only Guarantee
              </span>
            </div>

            <div className="mt-5 space-y-2.5">
              {(status.telemetry ?? SAMPLE_TELEMETRY).map((ev, i) => (
                <motion.div
                  key={ev.id}
                  initial={{ opacity: 0, x: -16 }}
                  whileInView={{ opacity: 1, x: 0 }}
                  viewport={{ once: true, margin: '-20px' }}
                  transition={{ duration: 0.35, delay: i * 0.06 }}
                  className="flex flex-col gap-1.5 rounded-2xl border border-white/8 bg-black/35 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex items-center gap-3">
                    <span className="font-mono text-[11px] text-white/40 tabular-nums">{ev.ts}</span>
                    <span className="rounded-md bg-white/8 px-2 py-0.5 text-[11px] font-semibold text-[#64D2FF]">
                      {ev.node}
                    </span>
                    <span className="text-xs font-medium text-white/60">{ev.source}</span>
                  </div>
                  <div className="text-xs text-white/85">{ev.message}</div>
                </motion.div>
              ))}
            </div>
          </LiquidGlassCard>
        </section>
      </main>

      <footer className="border-t border-white/8 py-8 text-center text-xs text-white/45">
        Hardened Server Platform (HSP) · Rocky Linux 9 · Assessed via OpenSCAP · Formal CIS/ISO/FIPS certification not claimed.
      </footer>
    </div>
  )
}

export default App
