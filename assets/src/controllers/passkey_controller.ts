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
export default class extends Controller<HTMLFormElement> {
  static override targets = ['answer', 'status'];
  static override values = { options: String, failedLabel: String, unsupportedLabel: String };

  declare readonly answerTarget: HTMLInputElement;
  declare readonly statusTarget: HTMLElement;
  declare readonly hasStatusTarget: boolean;
  declare readonly optionsValue: string;
  declare readonly failedLabelValue: string;
  declare readonly unsupportedLabelValue: string;

  async register(event: Event): Promise<void> {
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
    } catch {
      this.report(this.failedLabelValue);
    }
  }

  async authenticate(event: Event): Promise<void> {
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
    } catch {
      this.report(this.failedLabelValue);
    }
  }

  private supported(): boolean {
    if (typeof window.PublicKeyCredential === 'undefined') {
      this.report(this.unsupportedLabelValue);
      return false;
    }

    return true;
  }

  private report(message: string): void {
    if (this.hasStatusTarget) {
      this.statusTarget.textContent = message;
    }
  }
}
