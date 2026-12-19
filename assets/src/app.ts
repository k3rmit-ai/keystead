// Entry point of Keystead's frontend (loaded through the importmap).
import '@hotwired/turbo';
import { startStimulusApp } from '@symfony/stimulus-bundle';

startStimulusApp();
