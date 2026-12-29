// Ephemeral WebRTC signaling for kapadia.org/drop and /stream.
// Matches peers by hashed IP (same network), 6-digit pairing code or stream link.
// Deploy with `npm run deploy:drop`. No KV here: join limits must not depend on a daily quota.
import { bindings, defineConfig, exports, triggers } from 'cf/config';

export default defineConfig({
  worker: {
    name: 'kapadia-drop',
    compatibilityDate: '2025-05-10',
    entrypoint: '../../drop-signaling.js',
    triggers: [
      triggers.fetch({ pattern: 'https://kapadia.org/ws/drop*', zone: 'kapadia.org' }),
    ],
    env: {
      DROP_ROOM: bindings.durableObject({ worker: 'kapadia-drop', exportName: 'DropRoom' }),
    },
    exports: {
      // SQLite-backed so it runs on the Workers Free plan. DropRoom never writes to storage.
      DropRoom: exports.durableObject({ storage: 'sqlite' }),
    },
  },
});
