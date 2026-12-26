import { Controller } from '@hotwired/stimulus';
const STORAGE_KEY = 'keystead.folderTree';
/**
 * Folder trees in the vault sidebar (templates/vault/_sidebar.html.twig).
 * The server opens the path to the current folder; this controller opens
 * and closes branches and remembers the choice for the browser session,
 * so the tree looks the same on the next page. The path to the current
 * folder always stays open.
 */
export default class extends Controller {
    connect() {
        const state = readState();
        for (const toggle of this.toggles()) {
            const id = toggle.dataset['folderId'];
            if (id === undefined || !(id in state) || this.onCurrentPath(toggle)) {
                continue;
            }
            setOpen(toggle, state[id] === true);
        }
    }
    toggle(event) {
        const toggle = event.currentTarget;
        if (!(toggle instanceof HTMLButtonElement)) {
            return;
        }
        const open = toggle.getAttribute('aria-expanded') !== 'true';
        setOpen(toggle, open);
        const id = toggle.dataset['folderId'];
        if (id !== undefined) {
            const state = readState();
            state[id] = open;
            writeState(state);
        }
    }
    toggles() {
        return Array.from(this.element.querySelectorAll('button.tree-toggle'));
    }
    /** The branch holds the current folder (the server opened it). */
    onCurrentPath(toggle) {
        const list = groupOf(toggle);
        return list !== null && list.querySelector('[aria-current]') !== null;
    }
}
function groupOf(toggle) {
    const id = toggle.getAttribute('aria-controls');
    return id === null ? null : document.getElementById(id);
}
function setOpen(toggle, open) {
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    const list = groupOf(toggle);
    if (list !== null) {
        list.hidden = !open;
    }
}
function readState() {
    try {
        const raw = window.sessionStorage.getItem(STORAGE_KEY);
        const parsed = raw === null ? {} : JSON.parse(raw);
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            return {};
        }
        const state = {};
        for (const [key, value] of Object.entries(parsed)) {
            if (typeof value === 'boolean') {
                state[key] = value;
            }
        }
        return state;
    }
    catch {
        return {};
    }
}
function writeState(state) {
    try {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    }
    catch {
        // Storage may be unavailable (private mode, quota): the tree still works.
    }
}
