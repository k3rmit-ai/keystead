import { Controller } from '@hotwired/stimulus';

interface Suggestion { value: string; label: string }

/**
 * Name suggestions for the access form: fills a <datalist> with active
 * users or groups whose name starts with what was typed (/vault/principals).
 */
export default class extends Controller {
  static override targets = ['input', 'list', 'type'];
  static override values = { url: String };

  declare readonly inputTarget: HTMLInputElement;
  declare readonly listTarget: HTMLDataListElement;
  declare readonly typeTargets: HTMLInputElement[];
  declare readonly urlValue: string;

  private timer: number | undefined;
  private request: AbortController | undefined;

  suggest(): void {
    window.clearTimeout(this.timer);
    const query = this.inputTarget.value.trim();
    if (query.length < 2) {
      return;
    }
    this.timer = window.setTimeout(() => void this.load(query), 250);
  }

  reset(): void {
    this.listTarget.replaceChildren();
  }

  override disconnect(): void {
    window.clearTimeout(this.timer);
    this.request?.abort();
  }

  private async load(query: string): Promise<void> {
    this.request?.abort();
    const request = new AbortController();
    this.request = request;
    const type = this.typeTargets.find((input) => input.checked)?.value ?? 'user';
    try {
      const response = await fetch(`${this.urlValue}?type=${encodeURIComponent(type)}&q=${encodeURIComponent(query)}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal: request.signal });
      if (!response.ok) {
        return;
      }
      const json = await response.json() as { suggestions?: Suggestion[] };
      this.listTarget.replaceChildren(...(json.suggestions ?? []).map((suggestion) => {
        const option = document.createElement('option');
        option.value = suggestion.value;
        option.label = suggestion.label;
        return option;
      }));
    } catch {
      // aborted or offline: no suggestions
    }
  }
}
