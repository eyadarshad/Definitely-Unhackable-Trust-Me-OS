import React, { useEffect, useRef, useState } from 'react'
import { animate, motion, useInView, useScroll, useTransform } from 'motion/react'

/**
 * MagicUI-style animated numeric counter triggered on viewport entry.
 */
export function NumberTicker({
  value,
  suffix = '',
  decimals = 0,
  className = ''
}: {
  value: number
  suffix?: string
  decimals?: number
  className?: string
}) {
  const ref = useRef<HTMLSpanElement>(null)
  const inView = useInView(ref, { once: true, margin: '-40px' })
  const [display, setDisplay] = useState('0')

  useEffect(() => {
    if (!inView) return
    const ctrl = animate(0, value, {
      duration: 1.3,
      ease: [0.22, 1, 0.36, 1],
      onUpdate: (latest) => {
        setDisplay(latest.toFixed(decimals))
      }
    })
    return () => ctrl.stop()
  }, [inView, value, decimals])

  return (
    <span ref={ref} className={`tabular-nums ${className}`}>
      {display}
      {suffix}
    </span>
  )
}

/**
 * Apple Fitness/Security inspired SVG spring ring gauge.
 */
export function ComplianceRing({
  percent,
  color = '#30D158',
  size = 112,
  stroke = 9,
  label
}: {
  percent: number
  color?: string
  size?: number
  stroke?: number
  label: string
}) {
  const ref = useRef<HTMLDivElement>(null)
  const inView = useInView(ref, { once: true, margin: '-30px' })
  const r = (size - stroke) / 2
  const circ = 2 * Math.PI * r

  return (
    <div ref={ref} className="relative flex flex-col items-center justify-center">
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth={stroke}
        />
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circ}
          initial={{ strokeDashoffset: circ }}
          animate={inView ? { strokeDashoffset: circ * (1 - Math.min(100, Math.max(0, percent)) / 100) } : {}}
          transition={{ duration: 1.4, ease: [0.22, 1, 0.36, 1] }}
          style={{ filter: `drop-shadow(0 0 10px ${color}66)` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-xl font-semibold tracking-tight text-white tabular-nums">
          <NumberTicker value={percent} suffix="%" />
        </span>
        <span className="text-[10px] font-medium uppercase tracking-wider text-white/50">{label}</span>
      </div>
    </div>
  )
}

/**
 * Scroll-driven vertical parallax wrapper using Framer Motion useScroll + useTransform.
 */
export function ScrollParallaxColumn({
  children,
  offset = 36,
  className = ''
}: {
  children: React.ReactNode
  offset?: number
  className?: string
}) {
  const ref = useRef<HTMLDivElement>(null)
  const { scrollYProgress } = useScroll({
    target: ref,
    offset: ['start end', 'end start']
  })
  const y = useTransform(scrollYProgress, [0, 1], [offset, -offset])

  return (
    <motion.div ref={ref} style={{ y }} className={className}>
      {children}
    </motion.div>
  )
}
