import { Controller } from '@hotwired/stimulus';
/**
 * Name suggestions for the access form: fills a <datalist> with active
 * users or groups whose name starts with what was typed (/vault/principals).
 */
export default class default_1 extends Controller {
    static { this.targets = ['input', 'list', 'type']; }
    static { this.values = { url: String }; }
    suggest() {
        window.clearTimeout(this.timer);
        const query = this.inputTarget.value.trim();
        if (query.length < 2) {
            return;
        }
        this.timer = window.setTimeout(() => void this.load(query), 250);
    }
    reset() {
        this.listTarget.replaceChildren();
    }
    disconnect() {
        window.clearTimeout(this.timer);
        this.request?.abort();
    }
    async load(query) {
        this.request?.abort();
        const request = new AbortController();
        this.request = request;
        const type = this.typeTargets.find((input) => input.checked)?.value ?? 'user';
        try {
            const response = await fetch(`${this.urlValue}?type=${encodeURIComponent(type)}&q=${encodeURIComponent(query)}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal: request.signal });
            if (!response.ok) {
                return;
            }
            const json = await response.json();
            this.listTarget.replaceChildren(...(json.suggestions ?? []).map((suggestion) => {
                const option = document.createElement('option');
                option.value = suggestion.value;
                option.label = suggestion.label;
                return option;
            }));
        }
        catch {
            // aborted or offline: no suggestions
        }
    }
}
