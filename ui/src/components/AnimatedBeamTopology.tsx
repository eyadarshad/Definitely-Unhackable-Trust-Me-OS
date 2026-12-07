import { useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { ShieldAlert, ShieldCheck, Lock, Server, Database, Globe, KeyRound, Network, Box } from 'lucide-react'
import { HSP_ROLES, type RoleSpec } from '../data/hspData'
import { LiquidGlassCard } from './ui/LiquidGlassCard'

const ROLE_ICONS: Record<RoleSpec['id'], typeof Globe> = {
  gw: Globe,
  db: Database,
  mgmt: Server,
  idp: KeyRound,
  dns: Network,
  app: Box
}

/**
 * MagicUI-inspired interactive Animated Beam Topology across all 6 isolated HSP trust roles.
 * Includes live "Simulate Public Attack Probe" mode demonstrating nftables default-deny blocking.
 */
export function AnimatedBeamTopology() {
  const [selectedId, setSelectedId] = useState<RoleSpec['id']>('gw')
  const [attackMode, setAttackMode] = useState(false)

  const selected = HSP_ROLES.find((r) => r.id === selectedId) ?? HSP_ROLES[0]

  return (
    <LiquidGlassCard className="p-6 md:p-8" spotlightColor="rgba(94, 92, 230, 0.16)" hoverLift={false}>
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-3 py-1 text-[11px] font-medium text-[#64D2FF]">
            <ShieldCheck className="h-3.5 w-3.5" /> One Server, One Primary Trust Role
          </span>
          <h3 className="mt-2.5 text-2xl font-semibold tracking-tight text-white">
            Zero-Trust VLAN Segmentation Topology
          </h3>
          <p className="mt-1 text-sm text-white/60">
            Click any isolated tier to inspect SELinux enforcement, nftables allow-lists, and LUKS2 encryption.
          </p>
        </div>

        <motion.button
          whileTap={{ scale: 0.96 }}
          onClick={() => setAttackMode((v) => !v)}
          className={`inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold transition-all cursor-pointer ${
            attackMode
              ? 'bg-[#FF453A]/20 text-[#FF6961] border border-[#FF453A]/40 shadow-[0_0_24px_rgba(255,69,58,0.28)]'
              : 'bg-white/8 text-white/85 border border-white/15 hover:bg-white/12'
          }`}
        >
          <ShieldAlert className="h-4 w-4" />
          {attackMode ? 'Attack Probe Active (Blocked at Edge)' : 'Simulate Public Attack Probe'}
        </motion.button>
      </div>

      {/* Interactive SVG Beam Stage + Role Nodes */}
      <div className="relative mt-8 rounded-2xl border border-white/10 bg-[#04070D]/80 p-5 md:p-7 overflow-hidden">
        <div className="bg-grid-subtle pointer-events-none absolute inset-0 opacity-60" />

        {/* Animated SVG Data Beams connecting tiers */}
        <svg
          viewBox="0 0 900 220"
          className="pointer-events-none absolute inset-0 hidden h-full w-full lg:block"
          preserveAspectRatio="none"
        >
          <defs>
            <linearGradient id="beamBlue" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#0A84FF" stopOpacity="0.1" />
              <stop offset="50%" stopColor="#0A84FF" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#30D158" stopOpacity="0.2" />
            </linearGradient>
            <linearGradient id="beamRed" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#FF453A" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#FF453A" stopOpacity="0.15" />
            </linearGradient>
          </defs>

          {/* Legitimate Private VLAN Flow: GW -> APP -> DB */}
          <path d="M 180 65 C 280 65, 330 65, 430 65" stroke="rgba(255,255,255,0.08)" strokeWidth="2" fill="none" />
          <motion.path
            d="M 180 65 C 280 65, 330 65, 430 65"
            stroke="url(#beamBlue)"
            strokeWidth="2.5"
            strokeDasharray="16 140"
            fill="none"
            animate={{ strokeDashoffset: [156, 0] }}
            transition={{ repeat: Infinity, duration: 2.2, ease: 'linear' }}
          />

          <path d="M 470 65 C 580 65, 620 65, 720 65" stroke="rgba(255,255,255,0.08)" strokeWidth="2" fill="none" />
          <motion.path
            d="M 470 65 C 580 65, 620 65, 720 65"
            stroke="url(#beamBlue)"
            strokeWidth="2.5"
            strokeDasharray="16 140"
            fill="none"
            animate={{ strokeDashoffset: [156, 0] }}
            transition={{ repeat: Infinity, duration: 2.2, delay: 0.6, ease: 'linear' }}
          />

          {/* mTLS Telemetry & Wazuh Flow down to MGMT */}
          <path d="M 180 155 C 320 155, 520 155, 720 155" stroke="rgba(191,90,242,0.12)" strokeWidth="2" fill="none" />
          <motion.path
            d="M 180 155 C 320 155, 520 155, 720 155"
            stroke="#BF5AF2"
            strokeOpacity="0.85"
            strokeWidth="2"
            strokeDasharray="12 120"
            fill="none"
            animate={{ strokeDashoffset: [132, 0] }}
            transition={{ repeat: Infinity, duration: 2.8, ease: 'linear' }}
          />

          {/* Blocked Attack Probe Beam when attackMode is active */}
          {attackMode && (
            <motion.path
              d="M 40 30 C 160 10, 420 10, 680 42"
              stroke="url(#beamRed)"
              strokeWidth="2.5"
              strokeDasharray="8 8"
              fill="none"
              initial={{ pathLength: 0, opacity: 0 }}
              animate={{ pathLength: 0.42, opacity: 1 }}
              transition={{ duration: 0.7, ease: 'easeOut' }}
            />
          )}
        </svg>

        <div className="relative z-10 grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
          {HSP_ROLES.map((role) => {
            const Icon = ROLE_ICONS[role.id]
            const active = role.id === selectedId
            const blockedByAttack = attackMode && (role.id === 'db' || role.id === 'mgmt' || role.id === 'idp')

            return (
              <motion.button
                key={role.id}
                onClick={() => setSelectedId(role.id)}
                whileHover={{ scale: 1.015 }}
                whileTap={{ scale: 0.985 }}
                className={`relative flex flex-col items-start rounded-2xl border p-4 text-left transition-all cursor-pointer ${
                  active
                    ? 'border-white/30 bg-white/10 shadow-[0_8px_32px_rgba(0,0,0,0.45)]'
                    : 'border-white/8 bg-white/[0.03] hover:border-white/18 hover:bg-white/[0.06]'
                }`}
              >
                {active && (
                  <motion.div
                    layoutId="activeTopologyRing"
                    className="pointer-events-none absolute inset-0 rounded-2xl border-2"
                    style={{ borderColor: role.accent }}
                    transition={{ type: 'spring', stiffness: 360, damping: 28 }}
                  />
                )}

                <div className="flex w-full items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <div
                      className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/10"
                      style={{ backgroundColor: `${role.accent}22`, color: role.accent }}
                    >
                      <Icon className="h-4.5 w-4.5" />
                    </div>
                    <div>
                      <div className="text-[11px] font-medium uppercase tracking-wider text-white/50">
                        {role.badge} · {role.hostname}
                      </div>
                      <div className="text-sm font-semibold text-white">{role.name}</div>
                    </div>
                  </div>
                  {blockedByAttack ? (
                    <span className="rounded-full bg-[#FF453A]/20 px-2 py-0.5 text-[10px] font-semibold text-[#FF6961]">
                      DROP
                    </span>
                  ) : (
                    <span className="rounded-full bg-[#30D158]/15 px-2 py-0.5 text-[10px] font-semibold text-[#30D158]">
                      ENFORCING
                    </span>
                  )}
                </div>

                <div className="mt-3 flex flex-wrap gap-1.5 text-[11px] text-white/65 tabular-nums">
                  <span className="rounded-md bg-black/40 px-2 py-0.5 border border-white/8">
                    Mgmt: {role.mgmtIp}
                  </span>
                  <span className="rounded-md bg-black/40 px-2 py-0.5 border border-white/8">
                    Priv: {role.privIp}
                  </span>
                </div>
              </motion.button>
            )
          })}
        </div>
      </div>

      {/* Morphing Detail Inspector Sheet */}
      <AnimatePresence mode="wait">
        <motion.div
          key={selected.id}
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -8 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          className="mt-5 grid grid-cols-1 gap-4 rounded-2xl border border-white/10 bg-white/[0.03] p-5 md:grid-cols-3"
        >
          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-white/45">Role Boundary</div>
            <div className="mt-1 text-base font-semibold text-white">
              {selected.hostname} ({selected.trustZone})
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-white/65">{selected.summary}</p>
          </div>

          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-white/45">nftables Allow-List</div>
            <ul className="mt-2 space-y-1.5">
              {selected.portsAllowed.map((p) => (
                <li key={p} className="flex items-center gap-2 text-xs text-white/80">
                  <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: selected.accent }} />
                  <code className="font-mono text-[11px]">{p}</code>
                </li>
              ))}
            </ul>
          </div>

          <div className="space-y-2.5">
            <div>
              <div className="text-xs font-medium uppercase tracking-wider text-white/45">MAC & Disk Encryption</div>
              <div className="mt-1 flex items-center gap-1.5 text-xs text-[#30D158]">
                <Lock className="h-3.5 w-3.5" /> {selected.macPolicy}
              </div>
              <div className="mt-1 text-xs text-white/70">{selected.luksMode}</div>
            </div>
            <div className="rounded-xl bg-black/50 px-3 py-2 border border-white/8">
              <code className="block truncate font-mono text-[11px] text-[#64D2FF]">{selected.deployCmd}</code>
            </div>
          </div>
        </motion.div>
      </AnimatePresence>
    </LiquidGlassCard>
  )
}
