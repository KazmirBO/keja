import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@xterm/xterm/css/xterm.css';
import './tokens.css';
import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { installDropGuard } from './lib/dropGuard';

// Upuszczenie pliku albo linku poza obsługiwanymi miejscami nie może przenieść okna na inną stronę.
installDropGuard(window);

mount(App, { target: document.getElementById('app')! });
