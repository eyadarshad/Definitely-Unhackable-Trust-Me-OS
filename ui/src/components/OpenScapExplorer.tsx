import { useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { CheckCircle2, AlertTriangle, XCircle, FileCheck2 } from 'lucide-react'
import { SAMPLE_OSCAP_RULES, type OscapRule } from '../data/hspData'
import { LiquidGlassCard } from './ui/LiquidGlassCard'
import { ComplianceRing } from './ui/MotionPrimitives'

type FilterMode = 'ALL' | 'FAIL_BEFORE' | 'EXCEPTION'

export function OpenScapExplorer({
  rules = SAMPLE_OSCAP_RULES,
  stockScore = 41,
  hspScore = 94
}: {
  rules?: OscapRule[]
  stockScore?: number
  hspScore?: number
}) {
  const [filter, setFilter] = useState<FilterMode>('ALL')
  const [viewState, setViewState] = useState<'AFTER' | 'BEFORE'>('AFTER')

  const filtered = rules.filter((r) => {
    if (filter === 'FAIL_BEFORE') return r.stockStatus === 'FAIL'
    if (filter === 'EXCEPTION') return r.hspStatus === 'EXCEPTION'
    return true
  })

  return (
    <LiquidGlassCard className="p-6 md:p-8" spotlightColor="rgba(48, 209, 88, 0.14)" hoverLift={false}>
      <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-3 py-1 text-[11px] font-medium text-[#30D158]">
            <FileCheck2 className="h-3.5 w-3.5" /> Hero Auditor Deliverable · ssg-rl9-ds.xml
          </span>
          <h3 className="mt-2.5 text-2xl font-semibold tracking-tight text-white">
            OpenSCAP Before vs. After Evidence Explorer
          </h3>
          <p className="mt-1 max-w-xl text-sm text-white/60">
            Measured hardening against CIS Rocky Linux 9 Server Level 1. Numeric score never overrides unresolved
            Critical findings or documented exceptions.
          </p>
        </div>

        {/* Animated Comparison Rings */}
        <div className="flex items-center gap-6 self-start rounded-2xl border border-white/10 bg-black/30 px-6 py-4">
          <ComplianceRing percent={stockScore} color="#FF9F0A" size={96} stroke={8} label="Stock RL9" />
          <div className="text-xs font-medium text-white/40">→</div>
          <ComplianceRing percent={hspScore} color="#30D158" size={96} stroke={8} label="HSP v1.0" />
        </div>
      </div>

      {/* Segmented Controls (Apple HIG layoutId pill) */}
      <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-full border border-white/10 bg-black/40 p-1">
          {(['AFTER', 'BEFORE'] as const).map((mode) => (
            <button
              key={mode}
              onClick={() => setViewState(mode)}
              className="relative rounded-full px-4 py-1.5 text-xs font-semibold transition-colors cursor-pointer"
            >
              {viewState === mode && (
                <motion.span
                  layoutId="oscapViewPill"
                  className="absolute inset-0 rounded-full bg-white/14 border border-white/15"
                  transition={{ type: 'spring', stiffness: 400, damping: 30 }}
                />
              )}
              <span className="relative z-10 text-white">
                {mode === 'AFTER' ? 'HSP Hardened (After)' : 'Stock Rocky 9 (Before)'}
              </span>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(
            [
              ['ALL', 'All Controls'],
              ['FAIL_BEFORE', 'Remediated by HSP'],
              ['EXCEPTION', 'Formal Exceptions']
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setFilter(key)}
              className={`rounded-full px-3.5 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                filter === key
                  ? 'bg-[#0A84FF]/25 text-[#64D2FF] border border-[#0A84FF]/40'
                  : 'bg-white/5 text-white/60 border border-white/10 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Animated Rule Table */}
      <div className="mt-5 overflow-hidden rounded-2xl border border-white/10 bg-[#04070D]/70">
        <div className="divide-y divide-white/[0.06]">
          <AnimatePresence initial={false}>
            {filtered.map((rule) => {
              const status = viewState === 'AFTER' ? rule.hspStatus : rule.stockStatus
              return (
                <motion.div
                  key={rule.id}
                  layout
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.2 }}
                  className="flex flex-col gap-2 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between hover:bg-white/[0.03]"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-white/8 px-2 py-0.5 font-mono text-[10px] text-white/70">
                        {rule.controlRef}
                      </span>
                      <span className="text-[11px] font-medium text-white/45">{rule.domain}</span>
                      <span
                        className={`text-[10px] font-semibold ${
                          rule.severity === 'CRITICAL'
                            ? 'text-[#FF6961]'
                            : rule.severity === 'HIGH'
                            ? 'text-[#FFB340]'
                            : 'text-[#64D2FF]'
                        }`}
                      >
                        {rule.severity}
                      </span>
                    </div>
                    <div className="mt-1 text-sm font-medium text-white/90">{rule.title}</div>
                  </div>

                  <div className="shrink-0">
                    {status === 'PASS' && (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-[#30D158]/15 px-3 py-1 text-xs font-semibold text-[#30D158]">
                        <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                      </span>
                    )}
                    {status === 'FAIL' && (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-[#FF453A]/15 px-3 py-1 text-xs font-semibold text-[#FF6961]">
                        <XCircle className="h-3.5 w-3.5" /> FAIL
                      </span>
                    )}
                    {status === 'EXCEPTION' && (
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-[#FF9F0A]/15 px-3 py-1 text-xs font-semibold text-[#FFB340]">
                        <AlertTriangle className="h-3.5 w-3.5" /> EXCEPTION
                      </span>
                    )}
                  </div>
                </motion.div>
              )
            })}
          </AnimatePresence>
        </div>
      </div>
    </LiquidGlassCard>
  )
}
