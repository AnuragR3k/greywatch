// Greywatch application root.
//
//   "/"             — marketing landing page
//   "/dashboard/*"  — the SOC application (Shell + views)
//
// The dashboard is a separate component so its data hooks never run while the
// marketing page is displayed.

import { useEffect } from 'react'
import { useHashRoute } from './useHashRoute'
import { LandingPage } from '@/features/landing/LandingPage'
import { Dashboard } from '@/app/Dashboard'

export function App() {
  const { path, navigate } = useHashRoute()
  const isDashboard = path.startsWith('/dashboard')

  // Keep the document title meaningful per surface.
  useEffect(() => {
    if (isDashboard) {
      document.title = 'Greywatch · Security operations'
    } else if (path.startsWith('/why')) {
      document.title = 'Why Greywatch · Greywatch'
    } else if (path.startsWith('/how')) {
      document.title = 'How it works · Greywatch'
    } else {
      document.title = 'What is Greywatch · Greywatch'
    }
  }, [isDashboard, path])

  if (!isDashboard) {
    return <LandingPage path={path} onEnterDashboard={() => navigate('/dashboard')} />
  }
  return <Dashboard path={path} navigate={navigate} />
}
