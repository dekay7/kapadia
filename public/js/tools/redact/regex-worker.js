// Runs a visitor's own patterns off the page, so a slow one can be stopped.
import { findCustomMatches } from './text.js';

if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
  self.onmessage = ({ data }) => {
    try {
      self.postMessage({ matches: findCustomMatches(data.text, data.terms, { ...data.options, useRegex: true }) });
    } catch (err) {
      self.postMessage({ error: err.message });
    }
  };
}
