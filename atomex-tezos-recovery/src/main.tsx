import { Buffer } from "buffer";
// Taquito and a few transitive deps assume Node's Buffer is globally available.
// Polyfill before any other imports that might touch it.
(globalThis as unknown as { Buffer: typeof Buffer }).Buffer = Buffer;

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
