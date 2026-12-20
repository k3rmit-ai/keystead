import { Controller } from '@hotwired/stimulus';
/**
 * Shows or hides the value of a password input.
 *
 *   <div data-controller="visibility" data-visibility-show-label-value="Show" data-visibility-hide-label-value="Hide">
 *     <input type="password" data-visibility-target="input">
 *     <button type="button" data-action="visibility#toggle" data-visibility-target="button" aria-pressed="false">Show</button>
 *   </div>
 */
export default class default_1 extends Controller {
    static { this.targets = ['input', 'button']; }
    static { this.values = { showLabel: String, hideLabel: String }; }
    toggle(event) {
        event?.preventDefault();
        this.set(this.inputTarget.type === 'password');
    }
    /** Shows the value, for example after generating a password. */
    reveal() {
        this.set(true);
    }
    set(visible) {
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
