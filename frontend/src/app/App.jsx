// Greywatch application root.
//
//   "/"             — marketing landing page
//   "/access"       — console access / session status (no credentials collected)
//   "/dashboard/*"  — the SOC application (Shell + views)
//
// Each surface is its own lazily loaded chunk: operators opening the console
// never download the landing page's animation libraries, and visitors to the
// landing page never download the dashboard. The dashboard is also a separate
// component so its data hooks never run while the marketing page is displayed.

import { Suspense, lazy, useEffect } from 'react'
import { useHashRoute } from './useHashRoute'

const LandingPage = lazy(() =>
  import('@/features/landing/LandingPage').then((m) => ({ default: m.LandingPage })),
)
const AccessPage = lazy(() =>
  import('@/features/auth/AccessPage').then((m) => ({ default: m.AccessPage })),
)
const Dashboard = lazy(() =>
  import('@/app/Dashboard').then((m) => ({ default: m.Dashboard })),
)

function SurfaceFallback() {
  return <div className="min-h-screen bg-background" aria-busy="true" />
}

export function App() {
  const { path, navigate } = useHashRoute()
  const isDashboard = path.startsWith('/dashboard')
  // "/login" is the pre-v0.2.2 address; keep old bookmarks working.
  const isAccess = /^\/(access|login)(\?|$)/.test(path)

  // Keep the document title meaningful per surface.
  useEffect(() => {
    document.title = 'Greywatch'
  }, [])

  let surface
  if (isAccess) {
    surface = <AccessPage onOpenConsole={() => navigate('/dashboard')} onBack={() => navigate('/')} />
  } else if (isDashboard) {
    surface = <Dashboard path={path} navigate={navigate} />
  } else {
    surface = <LandingPage />
  }
  return <Suspense fallback={<SurfaceFallback />}>{surface}</Suspense>
}
