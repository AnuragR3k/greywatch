// Landing-page dashboard preview.
//
// A static screenshot of the real dashboard rendered with sample telemetry.
// Regenerate `public/dashboard-preview.webp` when the dashboard design changes.

export function SocPreview() {
  return (
    <figure className="w-full">
      <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#08080b] shadow-[0_40px_120px_rgba(0,0,0,0.6)]">
        <img
          src="/dashboard-preview.webp"
          width={1440}
          height={1132}
          alt="Greywatch dashboard overview with sample telemetry: KPI tiles, event-volume chart, activity heatmap, recent alerts, and the triage queue."
          className="block h-auto w-full"
          loading="lazy"
          decoding="async"
        />
      </div>
    </figure>
  )
}
