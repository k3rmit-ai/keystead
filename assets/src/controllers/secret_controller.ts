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
export default class extends Controller {
  static override values = { hideAfter: { type: Number, default: 60 }, maskedUrl: String };

  declare readonly hideAfterValue: number;
  declare readonly maskedUrlValue: string;

  private timer: number | undefined;

  override connect(): void {
    if (this.hideAfterValue > 0) {
      this.timer = window.setTimeout(() => this.hide(), this.hideAfterValue * 1000);
    }
  }

  override disconnect(): void {
    window.clearTimeout(this.timer);
  }

  hide(event?: Event): void {
    event?.preventDefault();
    window.clearTimeout(this.timer);
    for (const field of this.element.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('input, textarea')) {
      field.value = '';
    }
    const frame = this.element.closest('turbo-frame');
    if (frame !== null && this.maskedUrlValue !== '') {
      frame.setAttribute('src', this.maskedUrlValue);
    } else {
      this.element.replaceChildren();
    }
  }
}
