// Dashboard brand mark: the supplied angular wedge on a transparent field.
// The mark is tall and narrow, so callers size it by height and the width
// follows its native 0.42 aspect ratio. Fill follows currentColor so it can
// pick up the header's hover treatment without any backing tile.

export function GreywatchLogo({ height = 40, title, className = 'text-[#e8e8e8]', ...props }) {
  const width = Math.round(height * 0.42 * 100) / 100
  return (
    <svg
      width={width}
      height={height}
      viewBox="0 0 42 100"
      fill="currentColor"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : 'true'}
      aria-label={title}
      className={className}
      {...props}
    >
      <path d="M0 0h29.5L8.6 75.3H41.9L0 100Z" />
    </svg>
  )
}

export default GreywatchLogo
