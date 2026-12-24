import { Controller } from '@hotwired/stimulus';

/**
 * The page shown while the worker parses an import (ADR 0045): submits its
 * form again after a short delay, until the server answers with the
 * preview. Without JavaScript the user presses the form's button.
 *
 *   <form data-controller="import-wait" data-import-wait-delay-value="1500">
 */
export default class extends Controller<HTMLFormElement> {
  static override values = { delay: { type: Number, default: 1500 } };

  declare readonly delayValue: number;
  private timer: number | undefined;

  override connect(): void {
    this.timer = window.setTimeout(() => this.element.requestSubmit(), this.delayValue);
  }

  override disconnect(): void {
    window.clearTimeout(this.timer);
  }
}
