import { Controller } from '@hotwired/stimulus';
import { MAX_TEXT_BYTES, seal, textBytes } from '../lib/secure_send.js';
/**
 * Secure Send, sender (ADR 0038): encrypts the text in the browser, posts
 * ciphertext, salt and access value (never the text, the key or the
 * password) and shows the link with the key in its fragment.
 */
export default class default_1 extends Controller {
    static { this.targets = ['form', 'text', 'password', 'submit', 'status', 'result', 'link']; }
    static { this.values = { failedLabel: String, tooLongLabel: String, unsupportedLabel: String, workingLabel: String }; }
    connect() {
        // Filled in from an item ("Send securely"), then forgotten.
        const prefill = window.sessionStorage.getItem('keystead-send-prefill');
        if (prefill !== null) {
            window.sessionStorage.removeItem('keystead-send-prefill');
            this.textTarget.value = prefill;
        }
    }
    async create(event) {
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
            const json = await response.json();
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
            this.resultTarget.querySelector('h2')?.focus();
            this.linkTarget.select();
        }
        catch {
            this.statusTarget.textContent = this.failedLabelValue;
            this.submitTarget.disabled = false;
        }
    }
}
