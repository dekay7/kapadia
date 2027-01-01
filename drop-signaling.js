// Cloudflare Worker entrypoint for kapadia.org/drop and /webcam WebRTC signaling.
// Only exports the Durable Object class and default fetch handler (required by workerd).
import { DropRoom, handleSignalingRequest } from './functions/lib/drop-signaling-core.js';

export { DropRoom };

export default {
  fetch: handleSignalingRequest,
};
