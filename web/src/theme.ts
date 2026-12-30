import { createTheme } from '@mui/material/styles'

/** Follows the light or dark setting of the person's device. */
export const theme = createTheme({
  cssVariables: true,
  colorSchemes: {
    light: {
      palette: {
        primary: { main: '#135e4b' },
        background: { default: '#f4f6f5', paper: '#ffffff' },
      },
    },
    dark: {
      palette: {
        primary: { main: '#6fcfb2' },
        background: { default: '#121715', paper: '#1a211e' },
      },
    },
  },
  shape: { borderRadius: 8 },
  typography: {
    fontFamily: '"Roboto Variable", system-ui, sans-serif',
    h1: { fontSize: '1.625rem', fontWeight: 600, lineHeight: 1.25 },
    h2: { fontSize: '1.0625rem', fontWeight: 600, lineHeight: 1.4 },
    h3: { fontSize: '0.9375rem', fontWeight: 600, lineHeight: 1.4 },
    button: { textTransform: 'none', fontWeight: 600 },
  },
  components: {
    MuiButton: { defaultProps: { disableElevation: true } },
    MuiTextField: { defaultProps: { size: 'small', fullWidth: true } },
    MuiTableRow: { styleOverrides: { root: { 'tbody &:last-child > td': { borderBottom: 0 } } } },
    MuiTableCell: { styleOverrides: { head: { fontWeight: 600, whiteSpace: 'nowrap' } } },
  },
})
