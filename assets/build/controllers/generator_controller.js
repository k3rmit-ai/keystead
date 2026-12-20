import { Controller } from '@hotwired/stimulus';
import { clampLength, entropyBits, generate } from '../lib/password_generator.js';
/**
 * Fills a password input with a generated password. The options are read
 * from the controller's form controls; nothing leaves the browser.
 *
 *   <div data-controller="generator" data-generator-auto-value="true">
 *     <input data-generator-target="output">
 *     <button data-action="generator#generate">Generate</button>
 *     …length range, class checkboxes, strength text (see _generator_options.html.twig)
 *   </div>
 *
 * With auto, a password is generated at once and again on every option
 * change; otherwise only when asked.
 */
export default class default_1 extends Controller {
    static { this.targets = ['output', 'length', 'lengthLabel', 'lower', 'upper', 'digits', 'symbols', 'ambiguous', 'strength']; }
    static { this.values = { auto: { type: Boolean, default: false } }; }
    connect() {
        this.showStrength();
        if (this.autoValue) {
            this.generate();
        }
    }
    generate(event) {
        event?.preventDefault();
        const options = this.options();
        if (!this.hasAnyClass(options)) {
            this.lowerTarget.checked = true;
            options.lower = true;
        }
        this.outputTarget.value = generate(options);
        this.outputTarget.dispatchEvent(new Event('input', { bubbles: true }));
        this.showStrength();
    }
    update() {
        this.showStrength();
        if (this.autoValue) {
            this.generate();
        }
    }
    options() {
        return {
            length: clampLength(Number(this.lengthTarget.value)),
            lower: this.lowerTarget.checked,
            upper: this.upperTarget.checked,
            digits: this.digitsTarget.checked,
            symbols: this.symbolsTarget.checked,
            avoidAmbiguous: this.ambiguousTarget.checked,
        };
    }
    hasAnyClass(options) {
        return options.lower || options.upper || options.digits || options.symbols;
    }
    showStrength() {
        const options = this.options();
        this.lengthLabelTarget.value = String(options.length);
        const label = this.strengthTarget.dataset['bitsLabel'] ?? '%bits%';
        this.strengthTarget.textContent = label.replace('%bits%', String(entropyBits(options)));
    }
}
