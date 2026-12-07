import { useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { Layers, Terminal, Copy, Check } from 'lucide-react'
import { LiquidGlassCard } from './ui/LiquidGlassCard'

const DELIVERY_MODES = [
  {
    id: 'v1-packer',
    label: 'v1.0 Packer + Ansible',
    tagline: 'Production Rocky Linux 9 Golden Images + Idempotent Drift Reconciliation',
    highlights: [
      'x86-64-v2 compatible across older institutional hardware',
      'SELinux Enforcing + ComplianceAsCode ssg-rl9-ds.xml OpenSCAP baseline',
      'Packer QCOW2 + Kickstart OEMDRV ISOs + signed DNF overlay repo',
      'TPM2 PCR7 LUKS2 unlock with off-host recovery key escrow'
    ],
    snippet: `# Build verified Rocky 9 golden image + signed evidence\nbash build/packer/build-golden-image.sh gw --sign\n\n# Deploy & reconcile fleet via Ansible\nansible-playbook -i ansible/inventory/hosts.ini ansible/playbooks/site.yml`
  },
  {
    id: 'v2-bootc',
    label: 'v2.0 Atomic bootc',
    tagline: 'Cryptographic OCI Image Updates & True Atomic A/B Rollbacks',
    highlights: [
      'Immutable /usr built from build/bootc/Containerfile.rocky9-hsp',
      'Zero configuration drift across reboots and upgrades',
      'Instant cryptographic A/B rollback via bootc rollback',
      'Validated with bootc container lint in build pipeline'
    ],
    snippet: `# Build v2.0 Rocky Linux 9 atomic bootc OCI image\nbash build/bootc/build-bootc.sh gw localhost/hsp-rocky9-bootc:gw\n\n# On target bootc host: atomic upgrade & rollback\nsudo bootc upgrade && sudo systemctl reboot\nsudo bootc rollback`
  }
] as const

export function RolesAndBootcPanel() {
  const [tab, setTab] = useState<'v1-packer' | 'v2-bootc'>('v1-packer')
  const [copied, setCopied] = useState(false)
  const active = DELIVERY_MODES.find((m) => m.id === tab) ?? DELIVERY_MODES[0]

  const copySnippet = () => {
    navigator.clipboard?.writeText(active.snippet)
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  return (
    <LiquidGlassCard className="p-6 md:p-8" spotlightColor="rgba(10, 132, 255, 0.16)" hoverLift={false}>
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-3 py-1 text-[11px] font-medium text-[#0A84FF]">
            <Layers className="h-3.5 w-3.5" /> Platform Delivery Architecture
          </span>
          <h3 className="mt-2.5 text-2xl font-semibold tracking-tight text-white">
            v1.0 Packer/Ansible & v2.0 Atomic <code className="font-mono text-[#64D2FF]">bootc</code>
          </h3>
        </div>

        <div className="inline-flex rounded-full border border-white/10 bg-black/40 p-1 self-start">
          {DELIVERY_MODES.map((m) => (
            <button
              key={m.id}
              onClick={() => setTab(m.id)}
              className="relative rounded-full px-4 py-1.5 text-xs font-semibold cursor-pointer"
            >
              {tab === m.id && (
                <motion.span
                  layoutId="deliveryTabPill"
                  className="absolute inset-0 rounded-full bg-[#0A84FF]/30 border border-[#0A84FF]/50"
                  transition={{ type: 'spring', stiffness: 380, damping: 28 }}
                />
              )}
              <span className="relative z-10 text-white">{m.label}</span>
            </button>
          ))}
        </div>
      </div>

      <AnimatePresence mode="wait">
        <motion.div
          key={active.id}
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -8 }}
          transition={{ duration: 0.22 }}
          className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-2"
        >
          <div className="space-y-3">
            <div className="text-base font-semibold text-white">{active.tagline}</div>
            <ul className="space-y-2.5">
              {active.highlights.map((h) => (
                <li key={h} className="flex items-start gap-2.5 text-sm text-white/75">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#30D158]" />
                  <span>{h}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="rounded-2xl border border-white/10 bg-[#03050A] p-4">
            <div className="mb-3 flex items-center justify-between border-b border-white/8 pb-2.5">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-white/50">
                <Terminal className="h-3.5 w-3.5" /> Reproducible Build & Deploy
              </span>
              <button
                onClick={copySnippet}
                className="inline-flex items-center gap-1 rounded-lg bg-white/8 px-2.5 py-1 text-[11px] font-medium text-white/80 hover:bg-white/15 cursor-pointer"
              >
                {copied ? <Check className="h-3 w-3 text-[#30D158]" /> : <Copy className="h-3 w-3" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-[#9CDCFE]">{active.snippet}</pre>
          </div>
        </motion.div>
      </AnimatePresence>
    </LiquidGlassCard>
  )
}
