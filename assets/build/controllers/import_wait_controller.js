import { Controller } from '@hotwired/stimulus';
/**
 * The page shown while the worker parses an import (ADR 0045): submits its
 * form again after a short delay, until the server answers with the
 * preview. Without JavaScript the user presses the form's button.
 *
 *   <form data-controller="import-wait" data-import-wait-delay-value="1500">
 */
export default class default_1 extends Controller {
    static { this.values = { delay: { type: Number, default: 1500 } }; }
    connect() {
        this.timer = window.setTimeout(() => this.element.requestSubmit(), this.delayValue);
    }
    disconnect() {
        window.clearTimeout(this.timer);
    }
}
