import { Controller } from '@hotwired/stimulus';
import { clampLength, entropyBits, generate, type GeneratorOptions } from '../lib/password_generator.js';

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
export default class extends Controller {
  static override targets = ['output', 'length', 'lengthLabel', 'lower', 'upper', 'digits', 'symbols', 'ambiguous', 'strength'];
  static override values = { auto: { type: Boolean, default: false } };

  declare readonly outputTarget: HTMLInputElement;
  declare readonly lengthTarget: HTMLInputElement;
  declare readonly lengthLabelTarget: HTMLOutputElement;
  declare readonly lowerTarget: HTMLInputElement;
  declare readonly upperTarget: HTMLInputElement;
  declare readonly digitsTarget: HTMLInputElement;
  declare readonly symbolsTarget: HTMLInputElement;
  declare readonly ambiguousTarget: HTMLInputElement;
  declare readonly strengthTarget: HTMLElement;
  declare readonly autoValue: boolean;

  override connect(): void {
    this.showStrength();
    if (this.autoValue) {
      this.generate();
    }
  }

  generate(event?: Event): void {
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

  update(): void {
    this.showStrength();
    if (this.autoValue) {
      this.generate();
    }
  }

  private options(): GeneratorOptions {
    return {
      length: clampLength(Number(this.lengthTarget.value)),
      lower: this.lowerTarget.checked,
      upper: this.upperTarget.checked,
      digits: this.digitsTarget.checked,
      symbols: this.symbolsTarget.checked,
      avoidAmbiguous: this.ambiguousTarget.checked,
    };
  }

  private hasAnyClass(options: GeneratorOptions): boolean {
    return options.lower || options.upper || options.digits || options.symbols;
  }

  private showStrength(): void {
    const options = this.options();
    this.lengthLabelTarget.value = String(options.length);
    const label = this.strengthTarget.dataset['bitsLabel'] ?? '%bits%';
    this.strengthTarget.textContent = label.replace('%bits%', String(entropyBits(options)));
  }
}
