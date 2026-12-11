import { useEffect, useRef } from 'react'
import { cn } from '@/lib/utils'

/**
 * Animated integer. Shows a real value; renders an em dash (or the caller's
 * fallback) when the value is unknown rather than animating to zero.
 * Inspired by React Bits "CountUp".
 *
 * Deliberately GSAP-free: this is the only animation the dashboard uses, and a
 * requestAnimationFrame ease keeps the animation library out of the console
 * bundle entirely.
 */

function prefersReducedMotion() {
  if (typeof window === 'undefined' || !window.matchMedia) return false
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

const easeOutQuad = (t) => 1 - (1 - t) * (1 - t)
export function CountUp({ value, fallback = '—', className, duration = 0.5, format = (n) => n.toLocaleString() }) {
  const ref = useRef(null)
  const proxy = useRef({ v: 0 })

  useEffect(() => {
    const el = ref.current
    if (!el) return undefined
    const numeric = value == null ? null : Number(value)
    if (numeric == null || Number.isNaN(numeric)) {
      el.textContent = fallback
      return undefined
    }
    if (prefersReducedMotion()) {
      el.textContent = format(numeric)
      return undefined
    }
    const proxyState = proxy.current
    const from = proxyState.v
    const start = performance.now()
    let frame = 0
    const step = (now) => {
      const t = Math.min(1, (now - start) / (duration * 1000))
      proxyState.v = from + (numeric - from) * easeOutQuad(t)
      el.textContent = format(t < 1 ? Math.round(proxyState.v) : numeric)
      if (t < 1) frame = requestAnimationFrame(step)
    }
    frame = requestAnimationFrame(step)
    return () => { cancelAnimationFrame(frame); proxyState.v = numeric }
  }, [value, fallback, duration, format])

  return (
    <span ref={ref} className={cn('tabular-nums', className)}>
      {value == null ? fallback : format(Number(value))}
    </span>
  )
}
