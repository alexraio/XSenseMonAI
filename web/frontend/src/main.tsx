import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App'
import { initWebPlatformPolyfills } from './lib/webPlatformPolyfills'
import './styles/theme.css'

initWebPlatformPolyfills()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
