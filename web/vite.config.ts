import react from '@vitejs/plugin-react'
import { resolve } from 'node:path'
import { defineConfig, type Plugin, type ResolvedConfig } from 'vite'
import { createInvestigationService } from './server/investigations.mjs'

function dataDirectories(config: ResolvedConfig) {
  return [config.root, config.publicDir, resolve(config.root, config.build.outDir)].filter(Boolean)
}

function localInvestigations(): Plugin {
  return {
    name: 'local-investigations',
    configureServer(server) {
      const service = createInvestigationService({
        servedDirectories: [...dataDirectories(server.config), ...server.config.server.fs.allow],
      })
      server.middlewares.use(service.handle)
      server.httpServer?.once('close', service.close)
    },
    configurePreviewServer(server) {
      const service = createInvestigationService({ servedDirectories: dataDirectories(server.config) })
      server.middlewares.use(service.handle)
      server.httpServer.once('close', service.close)
    },
  }
}

export default defineConfig({
  base: './',
  server: { host: '127.0.0.1' },
  preview: { host: '127.0.0.1' },
  plugins: [react(), localInvestigations()],
})
