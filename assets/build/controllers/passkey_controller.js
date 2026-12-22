import { Controller } from '@hotwired/stimulus';
import { creationOptions, credentialJson, requestOptions } from '../lib/webauthn.js';
/**
 * Passkeys (ADR 0035): asks the browser for a new passkey (register) or
 * for a signature with an existing one (authenticate), puts the answer
 * into a hidden field and submits the form. The options come from the
 * server with the page.
 *
 *   <form data-controller="passkey" data-passkey-options-value="{…}" data-action="submit->passkey#register">
 *     <input type="hidden" name="credential" data-passkey-target="answer">
 *     <p data-passkey-target="status" role="status"></p>
 */
export default class default_1 extends Controller {
    static { this.targets = ['answer', 'status']; }
    static { this.values = { options: String, failedLabel: String, unsupportedLabel: String }; }
    async register(event) {
        if (this.answerTarget.value !== '') {
            return; // the answer is there: let the form go
        }
        event.preventDefault();
        if (!this.supported()) {
            return;
        }
        try {
            const credential = await navigator.credentials.create({ publicKey: creationOptions(JSON.parse(this.optionsValue)) });
            if (credential instanceof PublicKeyCredential) {
                this.answerTarget.value = credentialJson(credential);
                this.element.requestSubmit();
            }
        }
        catch {
            this.report(this.failedLabelValue);
        }
    }
    async authenticate(event) {
        event.preventDefault();
        if (!this.supported()) {
            return;
        }
        try {
            const credential = await navigator.credentials.get({ publicKey: requestOptions(JSON.parse(this.optionsValue)) });
            if (credential instanceof PublicKeyCredential) {
                this.answerTarget.value = credentialJson(credential);
                // The code field is not needed with a passkey.
                this.element.noValidate = true;
                this.element.requestSubmit();
            }
        }
        catch {
            this.report(this.failedLabelValue);
        }
    }
    supported() {
        if (typeof window.PublicKeyCredential === 'undefined') {
            this.report(this.unsupportedLabelValue);
            return false;
        }
        return true;
    }
    report(message) {
        if (this.hasStatusTarget) {
            this.statusTarget.textContent = message;
        }
    }
}
