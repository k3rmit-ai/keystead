import { Controller } from '@hotwired/stimulus';
/**
 * Copies a value to the clipboard and clears it again after a delay, if the
 * clipboard still holds that value.
 *
 *   <div data-controller="clipboard" data-clipboard-clear-after-value="30">
 *     <input data-clipboard-target="source" type="password" value="…">
 *     <button data-action="clipboard#copy">Copy</button>
 *     <span data-clipboard-target="status" hidden>Copied</span>
 *   </div>
 */
export default class default_1 extends Controller {
    static { this.targets = ['source', 'status']; }
    static { this.values = { clearAfter: { type: Number, default: 30 } }; }
    async copy(event) {
        event.preventDefault();
        const value = this.sourceTarget.value;
        await navigator.clipboard.writeText(value);
        if (this.hasStatusTarget) {
            this.statusTarget.hidden = false;
        }
        window.clearTimeout(this.clearTimer);
        if (this.clearAfterValue > 0) {
            this.clearTimer = window.setTimeout(() => void this.clear(value), this.clearAfterValue * 1000);
        }
    }
    disconnect() {
        window.clearTimeout(this.clearTimer);
    }
    async clear(copied) {
        if (this.hasStatusTarget) {
            this.statusTarget.hidden = true;
        }
        try {
            // Reading needs permission; without it, clear unconditionally.
            if ((await navigator.clipboard.readText()) !== copied) {
                return;
            }
        }
        catch {
            // fall through
        }
        await navigator.clipboard.writeText('');
    }
}
