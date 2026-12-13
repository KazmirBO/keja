import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/jetbrains-mono/400.css';
import './fonts/iosevka-term-nerd/iosevka-term-nerd.css';
import '@xterm/xterm/css/xterm.css';
import './tokens.css';
import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { installDropGuard } from './lib/dropGuard';

// Dropping a file or link outside the handled places must not take the window to another page.
installDropGuard(window);

mount(App, { target: document.getElementById('app')! });
