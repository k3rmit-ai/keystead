import { Controller } from '@hotwired/stimulus';
/**
 * Help icon with an explanation (templates/_tip.html.twig). CSS shows the
 * text on hover and focus; this controller keeps it inside the window and
 * hides it on Escape until the pointer or focus leaves (WCAG 1.4.13:
 * dismissible, hoverable, persistent).
 */
export default class default_1 extends Controller {
    static { this.targets = ['text']; }
    show() {
        this.element.classList.remove('tip-hidden');
        this.textTarget.style.removeProperty('--tip-shift');
        window.requestAnimationFrame(() => {
            const box = this.textTarget.getBoundingClientRect();
            const margin = 8;
            let shift = 0;
            if (box.right > window.innerWidth - margin) {
                shift = window.innerWidth - margin - box.right;
            }
            if (box.left + shift < margin) {
                shift = margin - box.left;
            }
            if (shift !== 0) {
                this.textTarget.style.setProperty('--tip-shift', `${Math.round(shift)}px`);
            }
        });
    }
    escape(event) {
        if (event.key === 'Escape' && !this.element.classList.contains('tip-hidden')) {
            event.preventDefault();
            event.stopPropagation();
            this.element.classList.add('tip-hidden');
        }
    }
    reset(event) {
        const next = event.relatedTarget;
        if (next instanceof Node && this.element.contains(next)) {
            return;
        }
        if (event.type === 'mouseleave' && this.element.contains(document.activeElement)) {
            return;
        }
        this.element.classList.remove('tip-hidden');
    }
}
