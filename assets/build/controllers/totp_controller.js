import { Controller } from '@hotwired/stimulus';
import { code, counter, parseSeed, remaining } from '../lib/totp.js';
/**
 * Shows the current code of a revealed TOTP seed and refreshes it every
 * second while the revealed secrets are on the page (ADR 0031).
 *
 *   <div data-controller="totp" data-totp-seed-value="otpauth://totp/…" data-totp-expires-label-value="Expires in %s s">
 *     <input data-totp-target="code"> <p data-totp-target="remaining"></p>
 *   </div>
 */
export default class default_1 extends Controller {
    constructor() {
        super(...arguments);
        this.parameters = null;
        this.step = -1;
    }
    static { this.targets = ['code', 'remaining']; }
    static { this.values = { seed: String, expiresLabel: String }; }
    connect() {
        this.parameters = parseSeed(this.seedValue);
        if (this.parameters === null) {
            this.remainingTarget.textContent = '—';
            return;
        }
        void this.tick();
        this.timer = window.setInterval(() => void this.tick(), 1000);
    }
    disconnect() {
        window.clearInterval(this.timer);
        this.codeTarget.value = '';
    }
    async tick() {
        if (this.parameters === null) {
            return;
        }
        const now = Date.now() / 1000;
        const step = counter(this.parameters, now);
        if (step !== this.step) {
            this.step = step;
            this.codeTarget.value = await code(this.parameters, now, window.crypto.subtle);
        }
        this.remainingTarget.textContent = this.expiresLabelValue.replace('%s', String(remaining(this.parameters, now)));
    }
}
