// Landing-page dashboard preview.
//
// A static screenshot of the real dashboard rendered with sample telemetry. It
// is not connected to live data and is labelled as a sample. Regenerate
// `public/dashboard-preview.webp` when the dashboard design changes.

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
      <figcaption className="mt-3 flex flex-wrap items-center justify-center gap-x-2 gap-y-1 text-center text-[11px] text-text-muted">
        <span className="rounded-full border border-severity-medium/30 bg-severity-medium/10 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide text-severity-medium">
          SAMPLE PREVIEW
        </span>
        <span>Dashboard screenshot with sample telemetry — not connected to live data.</span>
      </figcaption>
    </figure>
  )
}
