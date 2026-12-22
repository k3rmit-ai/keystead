import { Controller } from '@hotwired/stimulus';
import { code, counter, parseSeed, remaining, type TotpParameters } from '../lib/totp.js';

/**
 * Shows the current code of a revealed TOTP seed and refreshes it every
 * second while the revealed secrets are on the page (ADR 0031).
 *
 *   <div data-controller="totp" data-totp-seed-value="otpauth://totp/…" data-totp-expires-label-value="Expires in %s s">
 *     <input data-totp-target="code"> <p data-totp-target="remaining"></p>
 *   </div>
 */
export default class extends Controller {
  static override targets = ['code', 'remaining'];
  static override values = { seed: String, expiresLabel: String };

  declare readonly codeTarget: HTMLInputElement;
  declare readonly remainingTarget: HTMLElement;
  declare readonly seedValue: string;
  declare readonly expiresLabelValue: string;

  private parameters: TotpParameters | null = null;
  private step = -1;
  private timer: number | undefined;

  override connect(): void {
    this.parameters = parseSeed(this.seedValue);
    if (this.parameters === null) {
      this.remainingTarget.textContent = '—';
      return;
    }
    void this.tick();
    this.timer = window.setInterval(() => void this.tick(), 1000);
  }

  override disconnect(): void {
    window.clearInterval(this.timer);
    this.codeTarget.value = '';
  }

  private async tick(): Promise<void> {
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
