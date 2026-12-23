import { Controller } from '@hotwired/stimulus';
/**
 * "Send securely" on revealed secrets (ADR 0038): hands the shown fields
 * as "Label: value" lines to the new-send page through this tab's
 * sessionStorage (read and removed there) and opens it.
 *
 *   <button data-controller="send-prefill" data-send-prefill-url-value="/vault/sends/new" data-action="send-prefill#send">
 */
export default class default_1 extends Controller {
    static { this.values = { url: String }; }
    send(event) {
        event.preventDefault();
        const container = this.element.closest('.revealed');
        if (container === null) {
            return;
        }
        const lines = [];
        for (const secret of container.querySelectorAll('.secret')) {
            const label = secret.querySelector('label')?.textContent?.trim() ?? '';
            const source = secret.querySelector('[data-clipboard-target="source"]');
            if (source !== null && source.value !== '') {
                lines.push(source.value.includes('\n') ? `${label}:\n${source.value}` : `${label}: ${source.value}`);
            }
        }
        window.sessionStorage.setItem('keystead-send-prefill', lines.join('\n'));
        window.location.assign(this.urlValue);
    }
}
