import { Controller } from '@hotwired/stimulus';

/**
 * One code field for all changes on a page (StepUp).
 *
 * Without JavaScript every form that needs a recent second-factor
 * confirmation shows its own code field. When a page has two or more of
 * them, this controller hides those fields and shows one shared field below
 * the page heading instead; on submit it copies the shared code into the
 * submitted form. Fields that need a fresh code (deleting, exports) are not
 * targets and stay where they are.
 *
 *   <main data-controller="step-up" data-step-up-label-value="…" data-step-up-hint-value="…">
 *     <p data-step-up-target="field"><label …><input name="code" …></p>
 */
export default class extends Controller<HTMLElement> {
  static override targets = ['field'];
  static override values = { label: String, hint: String };

  declare readonly fieldTargets: HTMLElement[];
  declare readonly labelValue: string;
  declare readonly hintValue: string;

  private shared: HTMLInputElement | null = null;
  private box: HTMLElement | null = null;
  private readonly onSubmit = (event: SubmitEvent): void => this.submit(event);

  override connect(): void {
    const fields = this.fieldTargets.filter((field) => field.querySelector('input[name="code"]'));
    if (fields.length < 2) {
      return;
    }

    const box = document.createElement('section');
    box.className = 'panel step-up-shared';
    const label = document.createElement('label');
    label.htmlFor = 'step-up-shared-code';
    label.textContent = this.labelValue;
    const input = document.createElement('input');
    input.id = 'step-up-shared-code';
    input.className = 'step-up-code';
    input.inputMode = 'numeric';
    input.autocomplete = 'one-time-code';
    input.maxLength = 8;
    input.pattern = '[0-9 ]*';
    input.setAttribute('aria-describedby', 'step-up-shared-hint');
    const hint = document.createElement('span');
    hint.className = 'hint';
    hint.id = 'step-up-shared-hint';
    hint.textContent = this.hintValue;
    box.append(label, input, hint);

    const heading = this.element.querySelector('h1');
    if (heading) {
      heading.after(box);
    } else {
      this.element.prepend(box);
    }

    for (const field of fields) {
      field.hidden = true;
      const code = field.querySelector<HTMLInputElement>('input[name="code"]');
      if (code) {
        code.disabled = true;
      }
    }

    this.shared = input;
    this.box = box;
    this.element.addEventListener('submit', this.onSubmit, true);
  }

  override disconnect(): void {
    this.element.removeEventListener('submit', this.onSubmit, true);
    this.box?.remove();
    this.box = null;
    this.shared = null;
  }

  private submit(event: SubmitEvent): void {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !this.shared) {
      return;
    }
    const field = this.fieldTargets.find((target) => form.contains(target));
    const code = field?.querySelector<HTMLInputElement>('input[name="code"]');
    if (!code) {
      return;
    }
    const value = this.shared.value.trim();
    if (value === '' && code.required) {
      event.preventDefault();
      event.stopImmediatePropagation();
      this.shared.setAttribute('aria-invalid', 'true');
      this.shared.focus();
      return;
    }
    this.shared.removeAttribute('aria-invalid');
    code.disabled = false;
    code.value = value;
  }
}
