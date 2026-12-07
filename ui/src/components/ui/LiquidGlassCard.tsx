import React, { useRef } from 'react'
import { motion, useMotionTemplate, useMotionValue } from 'motion/react'
import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

interface LiquidGlassCardProps {
  children: React.ReactNode
  className?: string
  spotlightColor?: string
  hoverLift?: boolean
}

/**
 * Apple Liquid Glass + Aceternity/MagicUI cursor-tracking specular spotlight card.
 * Physics-based lift and smooth radial sheen without heavy DOM repaints.
 */
export function LiquidGlassCard({
  children,
  className,
  spotlightColor = 'rgba(10, 132, 255, 0.16)',
  hoverLift = true
}: LiquidGlassCardProps) {
  const cardRef = useRef<HTMLDivElement>(null)
  const mouseX = useMotionValue(-300)
  const mouseY = useMotionValue(-300)

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = cardRef.current?.getBoundingClientRect()
    if (!rect) return
    mouseX.set(e.clientX - rect.left)
    mouseY.set(e.clientY - rect.top)
  }

  const handleMouseLeave = () => {
    mouseX.set(-300)
    mouseY.set(-300)
  }

  const spotlightBg = useMotionTemplate`radial-gradient(380px circle at ${mouseX}px ${mouseY}px, ${spotlightColor}, transparent 75%)`

  return (
    <motion.div
      ref={cardRef}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      whileHover={hoverLift ? { y: -3, transition: { type: 'spring', stiffness: 320, damping: 24 } } : undefined}
      className={cn(
        'liquid-glass relative overflow-hidden rounded-3xl transition-colors duration-300 hover:border-white/20',
        className
      )}
    >
      <motion.div
        aria-hidden
        className="pointer-events-none absolute inset-0 opacity-80 transition-opacity duration-300"
        style={{ background: spotlightBg }}
      />
      <div className="relative z-10">{children}</div>
    </motion.div>
  )
}
