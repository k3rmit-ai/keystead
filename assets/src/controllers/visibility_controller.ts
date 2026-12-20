import { Controller } from '@hotwired/stimulus';

/**
 * Shows or hides the value of a password input.
 *
 *   <div data-controller="visibility" data-visibility-show-label-value="Show" data-visibility-hide-label-value="Hide">
 *     <input type="password" data-visibility-target="input">
 *     <button type="button" data-action="visibility#toggle" data-visibility-target="button" aria-pressed="false">Show</button>
 *   </div>
 */
export default class extends Controller {
  static override targets = ['input', 'button'];
  static override values = { showLabel: String, hideLabel: String };

  declare readonly inputTarget: HTMLInputElement;
  declare readonly buttonTarget: HTMLButtonElement;
  declare readonly hasButtonTarget: boolean;
  declare readonly showLabelValue: string;
  declare readonly hideLabelValue: string;

  toggle(event?: Event): void {
    event?.preventDefault();
    this.set(this.inputTarget.type === 'password');
  }

  /** Shows the value, for example after generating a password. */
  reveal(): void {
    this.set(true);
  }

  private set(visible: boolean): void {
    this.inputTarget.type = visible ? 'text' : 'password';
    if (this.hasButtonTarget) {
      this.buttonTarget.setAttribute('aria-pressed', String(visible));
      const label = visible ? this.hideLabelValue : this.showLabelValue;
      if (label !== '') {
        this.buttonTarget.textContent = label;
      }
    }
  }
}
