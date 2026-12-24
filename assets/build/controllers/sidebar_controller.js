import { Controller } from '@hotwired/stimulus';
/**
 * Left sidebar on narrow screens: the menu button in the top bar opens and
 * closes it. Without JavaScript the button stays hidden and the sidebar is
 * shown above the content. Escape closes the open sidebar and returns the
 * focus to the button; opening moves the focus to the first link.
 */
export default class default_1 extends Controller {
    static { this.targets = ['panel', 'toggle']; }
    connect() {
        if (!this.hasToggleTarget) {
            return;
        }
        this.element.classList.add('sidebar-collapsible');
        this.toggleTarget.hidden = false;
    }
    disconnect() {
        this.element.classList.remove('sidebar-collapsible', 'sidebar-open');
    }
    toggle() {
        if (this.element.classList.contains('sidebar-open')) {
            this.close();
        }
        else {
            this.open();
        }
    }
    escape(event) {
        if (event.key === 'Escape' && this.element.classList.contains('sidebar-open')) {
            event.preventDefault();
            this.close();
        }
    }
    open() {
        this.element.classList.add('sidebar-open');
        this.toggleTarget.setAttribute('aria-expanded', 'true');
        this.panelTarget.querySelector('a[href]')?.focus();
    }
    close() {
        this.element.classList.remove('sidebar-open');
        this.toggleTarget.setAttribute('aria-expanded', 'false');
        this.toggleTarget.focus();
    }
}
