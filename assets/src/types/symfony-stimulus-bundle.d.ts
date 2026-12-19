// The loader ships with symfony/stimulus-bundle (Composer), not with npm.
declare module '@symfony/stimulus-bundle' {
  import type { Application } from '@hotwired/stimulus';

  export function startStimulusApp(): Application;
}
