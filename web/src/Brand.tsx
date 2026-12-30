import Box from '@mui/material/Box'
import type { Theme } from '@mui/material/styles'

/** The logo and the name of the app. The browser tab has its own copy of the logo, in index.html. */
export function Brand() {
  return (
    <Box component="span" sx={{ display: 'flex', alignItems: 'center', gap: 1.5, fontSize: '1.0625rem', fontWeight: 700, lineHeight: 1.2 }}>
      <Box
        component="svg"
        viewBox="0 0 64 64"
        aria-hidden="true"
        sx={(theme: Theme) => ({ width: 32, height: 32, flexShrink: 0, color: '#135e4b', ...theme.applyStyles('dark', { color: '#1b7d63' }) })}
      >
        <rect x="2" y="2" width="60" height="60" rx="15" fill="currentColor" />
        <g transform="translate(9.95 9.32) scale(.7)">
          <circle cx="9.5" cy="16" r="5.5" fill="#ffc65c" />
          <path
            d="M9.5 30v20M25 50V30M25 37.5a7.5 7.5 0 0 1 15 0V50M40 37.5a7.5 7.5 0 0 1 15 0V50"
            fill="none"
            stroke="#fff"
            strokeWidth="8.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </g>
      </Box>
      Identity Manager
    </Box>
  )
}
