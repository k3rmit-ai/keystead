import { Controller } from '@hotwired/stimulus';
import { access, open } from '../lib/secure_send.js';
/**
 * Secure Send, recipient (ADR 0038): derives the access value from the key
 * in the URL fragment (and the password), gets the ciphertext with it and
 * decrypts it in the browser. The fragment never reaches the server.
 */
export default class default_1 extends Controller {
    constructor() {
        super(...arguments);
        this.key = '';
    }
    static { this.targets = ['form', 'password', 'submit', 'status', 'result', 'text']; }
    static { this.values = { salt: String, failedLabel: String, noKeyLabel: String, unsupportedLabel: String, workingLabel: String }; }
    connect() {
        this.key = window.location.hash.replace(/^#/, '');
        if (!/^[A-Za-z0-9_-]{43}$/.test(this.key)) {
            this.statusTarget.textContent = this.noKeyLabelValue;
            this.submitTarget.disabled = true;
        }
    }
    async open(event) {
        event.preventDefault();
        if (!window.isSecureContext || !window.crypto?.subtle) {
            this.statusTarget.textContent = this.unsupportedLabelValue;
            return;
        }
        this.submitTarget.disabled = true;
        this.statusTarget.textContent = this.workingLabelValue;
        try {
            const password = this.hasPasswordTarget ? this.passwordTarget.value : '';
            const subtle = window.crypto.subtle;
            const body = new FormData();
            body.set('access', await access(this.key, this.saltValue, password, subtle));
            const response = await fetch(this.formTarget.action, { method: 'POST', body, headers: { Accept: 'application/json' }, credentials: 'same-origin' });
            const json = await response.json();
            if (!response.ok || typeof json.payload !== 'string') {
                this.statusTarget.textContent = this.failedLabelValue;
                this.submitTarget.disabled = false;
                return;
            }
            this.textTarget.value = await open(this.key, this.saltValue, password, json.payload, subtle);
            // The key is no longer needed in the address bar or the history.
            window.history.replaceState(null, '', window.location.pathname);
            this.formTarget.hidden = true;
            this.resultTarget.hidden = false;
            this.resultTarget.querySelector('h2')?.focus();
        }
        catch {
            this.statusTarget.textContent = this.failedLabelValue;
            this.submitTarget.disabled = false;
        }
    }
}
