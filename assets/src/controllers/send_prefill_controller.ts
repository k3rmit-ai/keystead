import { Controller } from '@hotwired/stimulus';

/**
 * "Send securely" on revealed secrets (ADR 0038): hands the shown fields
 * as "Label: value" lines to the new-send page through this tab's
 * sessionStorage (read and removed there) and opens it.
 *
 *   <button data-controller="send-prefill" data-send-prefill-url-value="/vault/sends/new" data-action="send-prefill#send">
 */
export default class extends Controller<HTMLButtonElement> {
  static override values = { url: String };

  declare readonly urlValue: string;

  send(event: Event): void {
    event.preventDefault();
    const container = this.element.closest('.revealed');
    if (container === null) {
      return;
    }
    const lines: string[] = [];
    for (const secret of container.querySelectorAll<HTMLElement>('.secret')) {
      const label = secret.querySelector('label')?.textContent?.trim() ?? '';
      const source = secret.querySelector<HTMLInputElement | HTMLTextAreaElement>('[data-clipboard-target="source"]');
      if (source !== null && source.value !== '') {
        lines.push(source.value.includes('\n') ? `${label}:\n${source.value}` : `${label}: ${source.value}`);
      }
    }
    window.sessionStorage.setItem('keystead-send-prefill', lines.join('\n'));
    window.location.assign(this.urlValue);
  }
}
