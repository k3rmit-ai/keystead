import { Controller } from '@hotwired/stimulus';
import { MAX_TEXT_BYTES, seal, textBytes } from '../lib/secure_send.js';

/**
 * Secure Send, sender (ADR 0038): encrypts the text in the browser, posts
 * ciphertext, salt and access value (never the text, the key or the
 * password) and shows the link with the key in its fragment.
 */
export default class extends Controller {
  static override targets = ['form', 'text', 'password', 'submit', 'status', 'result', 'link'];
  static override values = { failedLabel: String, tooLongLabel: String, unsupportedLabel: String, workingLabel: String };

  declare readonly formTarget: HTMLFormElement;
  declare readonly textTarget: HTMLTextAreaElement;
  declare readonly passwordTarget: HTMLInputElement;
  declare readonly submitTarget: HTMLButtonElement;
  declare readonly statusTarget: HTMLElement;
  declare readonly resultTarget: HTMLElement;
  declare readonly linkTarget: HTMLInputElement;
  declare readonly failedLabelValue: string;
  declare readonly tooLongLabelValue: string;
  declare readonly unsupportedLabelValue: string;
  declare readonly workingLabelValue: string;

  override connect(): void {
    // Filled in from an item ("Send securely"), then forgotten.
    const prefill = window.sessionStorage.getItem('keystead-send-prefill');
    if (prefill !== null) {
      window.sessionStorage.removeItem('keystead-send-prefill');
      this.textTarget.value = prefill;
    }
  }

  async create(event: Event): Promise<void> {
    event.preventDefault();
    if (!window.isSecureContext || !window.crypto?.subtle) {
      this.statusTarget.textContent = this.unsupportedLabelValue;
      return;
    }
    const text = this.textTarget.value;
    if (textBytes(text) > MAX_TEXT_BYTES) {
      this.statusTarget.textContent = this.tooLongLabelValue;
      return;
    }
    this.submitTarget.disabled = true;
    this.statusTarget.textContent = this.workingLabelValue;
    try {
      const password = this.passwordTarget.value;
      const sealed = await seal(text, password, window.crypto);
      const body = new FormData(this.formTarget);
      body.set('salt', sealed.salt);
      body.set('access', sealed.access);
      body.set('payload', sealed.payload);
      body.set('password_protected', password === '' ? '0' : '1');
      const response = await fetch(this.formTarget.action, { method: 'POST', body, headers: { Accept: 'application/json' }, credentials: 'same-origin' });
      const json = await response.json() as { path?: string; error?: string };
      if (!response.ok || typeof json.path !== 'string') {
        this.statusTarget.textContent = this.failedLabelValue;
        this.submitTarget.disabled = false;
        return;
      }
      this.linkTarget.value = `${window.location.origin}${json.path}#${sealed.key}`;
      this.textTarget.value = '';
      this.passwordTarget.value = '';
      this.formTarget.hidden = true;
      this.resultTarget.hidden = false;
      this.resultTarget.querySelector<HTMLElement>('h2')?.focus();
      this.linkTarget.select();
    } catch {
      this.statusTarget.textContent = this.failedLabelValue;
      this.submitTarget.disabled = false;
    }
  }
}
