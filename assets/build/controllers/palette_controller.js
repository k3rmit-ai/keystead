import { Controller } from '@hotwired/stimulus';
/**
 * Command palette (Ctrl+K / Cmd+K): a modal dialog with a WAI-ARIA
 * combobox. Actions are filtered in the browser; items and folders come
 * from /vault/palette (the vault search, permission-filtered on the
 * server). Arrow keys move, Enter opens, Escape closes.
 */
export default class default_1 extends Controller {
    constructor() {
        super(...arguments);
        this.active = -1;
        this.opener = null;
    }
    static { this.targets = ['dialog', 'input', 'list', 'status']; }
    static { this.values = { url: String, actions: Array, groupActions: String, groupItems: String, groupFolders: String, empty: String, throttled: String, count: String }; }
    shortcut(event) {
        if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
            event.preventDefault();
            if (this.dialogTarget.open) {
                this.dialogTarget.close();
            }
            else {
                this.open();
            }
        }
    }
    open() {
        this.opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        this.inputTarget.value = '';
        this.render(this.matchingActions(''), [], []);
        this.dialogTarget.showModal();
        this.inputTarget.setAttribute('aria-expanded', 'true');
        this.inputTarget.focus();
    }
    closed() {
        window.clearTimeout(this.timer);
        this.request?.abort();
        this.inputTarget.setAttribute('aria-expanded', 'false');
        this.inputTarget.removeAttribute('aria-activedescendant');
        this.opener?.focus();
    }
    disconnect() {
        window.clearTimeout(this.timer);
        this.request?.abort();
    }
    search() {
        const query = this.inputTarget.value.trim();
        const actions = this.matchingActions(query);
        this.render(actions, [], []);
        window.clearTimeout(this.timer);
        this.request?.abort();
        if (query.length < 2) {
            return;
        }
        this.timer = window.setTimeout(() => void this.fetchMatches(query, actions), 250);
    }
    navigate(event) {
        const options = this.options();
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            if (options.length === 0) {
                return;
            }
            const step = event.key === 'ArrowDown' ? 1 : -1;
            this.select((this.active + step + options.length) % options.length);
        }
        else if (event.key === 'Home' && options.length > 0 && event.ctrlKey) {
            event.preventDefault();
            this.select(0);
        }
        else if (event.key === 'End' && options.length > 0 && event.ctrlKey) {
            event.preventDefault();
            this.select(options.length - 1);
        }
        else if (event.key === 'Enter') {
            event.preventDefault();
            const option = options[this.active] ?? options[0];
            if (option) {
                this.go(option);
            }
        }
    }
    async fetchMatches(query, actions) {
        const request = new AbortController();
        this.request = request;
        try {
            const response = await fetch(`${this.urlValue}?q=${encodeURIComponent(query)}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal: request.signal });
            if (response.status === 429) {
                this.statusTarget.textContent = this.throttledValue;
                return;
            }
            const json = await response.json();
            if (!request.signal.aborted) {
                this.render(actions, json.folders ?? [], json.items ?? []);
            }
        }
        catch {
            // aborted or offline: the actions stay
        }
    }
    matchingActions(query) {
        const needle = query.toLocaleLowerCase();
        return this.actionsValue.filter((action) => needle === '' || action.label.toLocaleLowerCase().includes(needle));
    }
    render(actions, folders, items) {
        this.listTarget.replaceChildren();
        this.active = -1;
        this.inputTarget.removeAttribute('aria-activedescendant');
        let n = 0;
        const group = (label, entries) => {
            if (entries.length === 0) {
                return;
            }
            const id = `palette-group-${label.replace(/\W+/g, '-').toLowerCase()}`;
            const element = document.createElement('div');
            element.setAttribute('role', 'group');
            element.setAttribute('aria-labelledby', id);
            const heading = document.createElement('div');
            heading.id = id;
            heading.className = 'palette-group';
            heading.setAttribute('role', 'presentation');
            heading.textContent = label;
            element.append(heading);
            for (const entry of entries) {
                const option = document.createElement('div');
                option.id = `palette-option-${n++}`;
                option.className = 'palette-option';
                option.setAttribute('role', 'option');
                option.setAttribute('aria-selected', 'false');
                option.dataset.url = entry.url;
                const title = document.createElement('span');
                title.textContent = entry.title;
                option.append(title);
                if (entry.detail) {
                    const detail = document.createElement('span');
                    detail.className = 'muted';
                    detail.textContent = ` ${entry.detail}`;
                    option.append(detail);
                }
                option.addEventListener('click', () => this.go(option));
                option.addEventListener('mousemove', () => this.select(this.options().indexOf(option)));
                element.append(option);
            }
            this.listTarget.append(element);
        };
        group(this.groupActionsValue, actions.map((action) => ({ title: action.label, url: action.url })));
        group(this.groupFoldersValue, folders);
        group(this.groupItemsValue, items);
        this.statusTarget.textContent = n === 0 ? this.emptyValue : this.countValue.replace('%count%', String(n));
        if (n === 0) {
            const empty = document.createElement('p');
            empty.className = 'muted palette-empty';
            empty.textContent = this.emptyValue;
            this.listTarget.append(empty);
        }
    }
    options() {
        return Array.from(this.listTarget.querySelectorAll('[role="option"]'));
    }
    select(index) {
        const options = this.options();
        options.forEach((option, i) => option.setAttribute('aria-selected', i === index ? 'true' : 'false'));
        this.active = index;
        const option = options[index];
        if (option) {
            this.inputTarget.setAttribute('aria-activedescendant', option.id);
            option.scrollIntoView({ block: 'nearest' });
        }
    }
    go(option) {
        const url = option.dataset.url;
        if (url && url.startsWith('/')) {
            this.opener = null;
            this.dialogTarget.close();
            window.location.assign(url);
        }
    }
}
