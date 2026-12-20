import { Controller } from '@hotwired/stimulus';
/**
 * Hides revealed secrets again: after a delay, or when asked. Hiding loads
 * the masked page into the surrounding Turbo frame, so the values leave
 * the DOM.
 *
 *   <turbo-frame id="secrets">
 *     <div data-controller="secret" data-secret-hide-after-value="60" data-secret-masked-url-value="/vault/items/…">
 *       …
 *       <button data-action="secret#hide">Hide</button>
 *     </div>
 *   </turbo-frame>
 */
export default class default_1 extends Controller {
    static { this.values = { hideAfter: { type: Number, default: 60 }, maskedUrl: String }; }
    connect() {
        if (this.hideAfterValue > 0) {
            this.timer = window.setTimeout(() => this.hide(), this.hideAfterValue * 1000);
        }
    }
    disconnect() {
        window.clearTimeout(this.timer);
    }
    hide(event) {
        event?.preventDefault();
        window.clearTimeout(this.timer);
        for (const field of this.element.querySelectorAll('input, textarea')) {
            field.value = '';
        }
        const frame = this.element.closest('turbo-frame');
        if (frame !== null && this.maskedUrlValue !== '') {
            frame.setAttribute('src', this.maskedUrlValue);
        }
        else {
            this.element.replaceChildren();
        }
    }
}
