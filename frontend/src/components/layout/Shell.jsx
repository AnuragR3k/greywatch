// Application shell: a rounded instrument frame with a horizontal header and a
// single flexible content column. There is no navigation rail — sections live in
// the top bar, and every page except Overview gets its heading here.

import { ErrorBoundary } from '@/components/ui/ErrorBoundary'
import { TopBar } from './TopBar'

export function Shell({
  navItems,
  activePath,
  onNavigate,
  title,
  subtitle,
  openAlerts = 0,
  apiState = 'unknown',
  onRefresh,
  refreshing = false,
  onSignOut,
  children,
}) {
  const isOverview = activePath === '/dashboard'

  return (
    <div className="gw-app h-screen w-full overflow-hidden bg-background lg:p-3">
      <div className="gw-app-frame flex h-full w-full flex-col overflow-hidden border-white/[0.06] lg:rounded-[22px] lg:border">
        <TopBar
          navItems={navItems}
          activePath={activePath}
          onNavigate={onNavigate}
          openAlerts={openAlerts}
          apiState={apiState}
          onRefresh={onRefresh}
          refreshing={refreshing}
          onSignOut={onSignOut}
        />

        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1480px] px-4 py-5 sm:px-6 lg:px-8 lg:py-6">
            {!isOverview && (
              <div className="mb-5">
                <h1 className="text-[30px] font-semibold leading-tight tracking-[-0.02em] text-text-primary">{title}</h1>
                {subtitle && <p className="mt-1 text-[16px] text-text-muted">{subtitle}</p>}
              </div>
            )}
            <ErrorBoundary>{children}</ErrorBoundary>
          </div>
        </main>
      </div>
    </div>
  )
}
