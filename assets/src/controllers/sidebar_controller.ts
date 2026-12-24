import { Controller } from '@hotwired/stimulus';

/**
 * Left sidebar on narrow screens: the menu button in the top bar opens and
 * closes it. Without JavaScript the button stays hidden and the sidebar is
 * shown above the content. Escape closes the open sidebar and returns the
 * focus to the button; opening moves the focus to the first link.
 */
export default class extends Controller<HTMLElement> {
  static override targets = ['panel', 'toggle'];

  declare readonly panelTarget: HTMLElement;
  declare readonly toggleTarget: HTMLButtonElement;
  declare readonly hasToggleTarget: boolean;

  override connect(): void {
    if (!this.hasToggleTarget) {
      return;
    }
    this.element.classList.add('sidebar-collapsible');
    this.toggleTarget.hidden = false;
  }

  override disconnect(): void {
    this.element.classList.remove('sidebar-collapsible', 'sidebar-open');
  }

  toggle(): void {
    if (this.element.classList.contains('sidebar-open')) {
      this.close();
    } else {
      this.open();
    }
  }

  escape(event: KeyboardEvent): void {
    if (event.key === 'Escape' && this.element.classList.contains('sidebar-open')) {
      event.preventDefault();
      this.close();
    }
  }

  private open(): void {
    this.element.classList.add('sidebar-open');
    this.toggleTarget.setAttribute('aria-expanded', 'true');
    this.panelTarget.querySelector<HTMLElement>('a[href]')?.focus();
  }

  private close(): void {
    this.element.classList.remove('sidebar-open');
    this.toggleTarget.setAttribute('aria-expanded', 'false');
    this.toggleTarget.focus();
  }
}
